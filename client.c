#include "sham.h"
#include <sys/select.h>
#include <errno.h>
#include <stdarg.h>

#define MAX_PAYLOAD_SIZE 1024
#define PACKET_BUFFER_SIZE 1400
#define CLIENT_BUFSIZE 8192

// --- Global variables ---
struct ClientConnectionState client;
bool chat_mode = true;
FILE* client_logs = NULL;
double loss_rate = 0.0;
char bufwaste[PACKET_BUFFER_SIZE];

char* stdin_buffer[1000];
int stdin_buffer_len = 0;
struct recv_buffer* recv_buf_head = NULL;

int bernoulli_trial(double probability) {
    double rand_num = (double)rand() / RAND_MAX;
    return (rand_num < probability) ? 1 : 0;
}

static void log_event(const char* format, ...) {
    if (!client_logs) return;

    char time_buffer[100];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    strftime(time_buffer, sizeof(time_buffer), "%Y-%m-%d %H:%M:%S", localtime(&tv.tv_sec));

    fprintf(client_logs, "[%s.%06ld] [LOG] ", time_buffer, tv.tv_usec);

    va_list args;
    va_start(args, format);
    vfprintf(client_logs, format, args);
    va_end(args);

    fprintf(client_logs, "\n");
    fflush(client_logs);
}

static void client_state_init(struct ClientConnectionState* st) {
    memset(st, 0, sizeof(*st));
    st->next_send_seq = 1;
    st->last_byte_acked = 0;
    st->recv_next = 1;
    st->client_window_size = CLIENT_BUFSIZE;
    st->server_window_size = 1024; // Default before handshake
    st->state = ESTABLISHED; 
    for(int i = 0; i < SHAM_WIN_SIZE; i++) st->buffer[i].in_use = 0;
}

bool initiate_connection(int udp_socket, struct sockaddr* peer, const char* output_filename, struct ClientConnectionState* st) {
    struct sham_header out;
    char inbuf[PACKET_BUFFER_SIZE];
    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    
    uint32_t client_seq = (uint32_t)((time(NULL) ^ getpid()) & 0x7fffffff) + 1;
    out.seq_num = htonl(client_seq);
    out.ack_num = htonl(0);
    out.flags = htons(SYN);
    out.window_size = htons(CLIENT_BUFSIZE);
    
    const int max_retries = 5;
    for (int attempt = 0; attempt < max_retries; ++attempt) {
        if (sendto(udp_socket, &out, sizeof(out), 0, peer, sizeof(struct sockaddr_in)) < 0) {
            perror("sendto (SYN)");
            return false;
        }
        if (attempt == 0) {
            log_event("SND SYN SEQ=%u", client_seq);
        }
    
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_socket, &rfds);
        struct timeval tv = { .tv_sec = TIMEOUT / 1000, .tv_usec = (TIMEOUT % 1000) * 1000 };
    
        int sel = select(udp_socket + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            perror("select");
            return false;
        } else if (sel == 0) {
            log_event("TIMEOUT waiting for SYN-ACK");
            continue;
        }
    
        int rn = recvfrom(udp_socket, inbuf, sizeof(inbuf), 0, (struct sockaddr*)&from, &fromlen);
        if (rn < (int)sizeof(struct sham_header)) continue;
    
        struct sham_header *hdr = (struct sham_header*)inbuf;
        uint16_t flags = ntohs(hdr->flags);
        uint32_t srv_seq = ntohl(hdr->seq_num);
        uint32_t ack = ntohl(hdr->ack_num);
    
        if (flags != SYN_ACK) continue;
        if (ack != client_seq + 1) continue;
    
        st->server_window_size = ntohs(hdr->window_size);
        log_event("RCV SYN-ACK SEQ=%u ACK=%u WIN=%u", srv_seq, ack, st->server_window_size);
    
        struct sham_header final_ack;
        final_ack.seq_num = htonl(client_seq + 1);
        final_ack.ack_num = htonl(srv_seq + 1);
        final_ack.flags = htons(ACK);
        final_ack.window_size = htons(CLIENT_BUFSIZE);
    
        if (sendto(udp_socket, &final_ack, sizeof(final_ack), 0, (struct sockaddr*)&from, fromlen) < 0) {
            perror("sendto (ACK)");
            return false;
        }
        log_event("SND ACK FOR SYN SEQ=%u ACK=%u", client_seq + 1, srv_seq + 1);

        if (!chat_mode && output_filename != NULL) {
            size_t fname_len = strlen(output_filename);
            size_t total_len = sizeof(struct sham_header) + fname_len;
            char* fname_buf = malloc(total_len);
            if (!fname_buf) {
                perror("malloc filename");
                return false;
            }
            struct sham_header* fh = (struct sham_header*)fname_buf;
            uint32_t fname_seq = client_seq + 1;
            fh->seq_num = htonl(fname_seq);
            fh->ack_num = htonl(srv_seq + 1);
            fh->flags = htons(DATA);
            fh->window_size = htons(CLIENT_BUFSIZE);
            memcpy(fname_buf + sizeof(struct sham_header), output_filename, fname_len);

            bool fname_acked = false;
            for (int attempt2 = 0; attempt2 < max_retries; ++attempt2) {
                if (sendto(udp_socket, fname_buf, total_len, 0, (struct sockaddr*)&from, fromlen) < 0) {
                    perror("sendto (FILENAME)");
                    free(fname_buf);
                    return false;
                }
                if (attempt2 == 0) {
                    log_event("SND FNAME SEQ=%u LEN=%zu", fname_seq, fname_len);
                }

                fd_set rf2;
                FD_ZERO(&rf2);
                FD_SET(udp_socket, &rf2);
                struct timeval tv2 = { .tv_sec = TIMEOUT / 1000, .tv_usec = (TIMEOUT % 1000) * 1000 };
                int sel2 = select(udp_socket + 1, &rf2, NULL, NULL, &tv2);
                if (sel2 < 0) {
                    perror("select");
                    free(fname_buf);
                    return false;
                } else if (sel2 == 0) {
                    log_event("TIMEOUT waiting for FNAME-ACK");
                    continue;
                }

                int rn2 = recvfrom(udp_socket, inbuf, sizeof(inbuf), 0, (struct sockaddr*)&from, &fromlen);
                if (rn2 < (int)sizeof(struct sham_header)) continue;
                struct sham_header* ackh = (struct sham_header*)inbuf;
                uint16_t aflags = ntohs(ackh->flags);
                uint32_t aack = ntohl(ackh->ack_num);
                if (aflags == ACK && aack == fname_seq + (uint32_t)fname_len) {
                    log_event("RCV ACK FOR FNAME ACK=%u", aack);
                    fname_acked = true;
                    break;
                }
            }
            free(fname_buf);
            if (!fname_acked) {
                fprintf(stderr, "Handshake failed: no ACK for filename after retries\n");
                return false;
            }
        }

        if (peer) memcpy(peer, &from, sizeof(from));
        printf("Connection established successfully.\n");
        return true;
    }
    fprintf(stderr, "Handshake failed: no SYN-ACK after %d attempts\n", max_retries);
    return false;
}

static int window_occupied(struct ClientConnectionState* st) {
    int c = 0;
    for(int i = 0; i < SHAM_WIN_SIZE; i++) if(st->buffer[i].in_use) c++;
    return c;
}

static int window_full(struct ClientConnectionState* st) {
    return window_occupied(st) >= SHAM_WIN_SIZE;
}

static void free_acked(struct ClientConnectionState* st, uint32_t ack_num) {
    for(int i = 0; i < SHAM_WIN_SIZE; i++) {
        if(st->buffer[i].in_use && st->buffer[i].seq_end <= ack_num) {
            free(st->buffer[i].data);
            st->buffer[i].data = NULL;
            st->buffer[i].in_use = 0;
        }
    }
    if(ack_num > st->last_byte_acked) {
        log_event("RCV ACK=%u", ack_num);
        st->last_byte_acked = ack_num;
    }
}

static void update_client_window(struct ClientConnectionState* st) {
    size_t buffered_bytes = 0;
    struct recv_buffer *it = recv_buf_head;
    while(it) {
        if(it->size > (int)sizeof(struct sham_header)) {
            buffered_bytes += (size_t)(it->size - sizeof(struct sham_header));
        }
        it = it->next;
    }
    st->client_window_size = (CLIENT_BUFSIZE > buffered_bytes) ? (uint16_t)(CLIENT_BUFSIZE - buffered_bytes) : 0;
}

static int send_data_line(int sock, struct sockaddr_in* peer_addr,
                          struct ClientConnectionState* st,
                          const char* data, size_t payload_len) {
    update_client_window(st);
    if(window_full(st)) return 0;

    if(payload_len == 0) return 0;

    size_t max_allowed_payload = PACKET_BUFFER_SIZE - sizeof(struct sham_header);
    if(payload_len > max_allowed_payload) {
        payload_len = max_allowed_payload;
    }

    uint32_t packets_in_flight = window_occupied(st);
    if (packets_in_flight * MAX_PAYLOAD_SIZE + payload_len > st->server_window_size) {
        return 0;
    }

    int slot = -1;
    for(int i = 0; i < SHAM_WIN_SIZE; i++) {
        if(!st->buffer[i].in_use) { slot = i; break; }
    }
    if(slot == -1) return 0;

    int total_len = sizeof(struct sham_header) + (int)payload_len;
    char* buf = (char*)malloc(total_len);
    if(!buf) return -1;

    struct sham_header* h = (struct sham_header*)buf;
    uint32_t seq = st->next_send_seq;
    h->seq_num = htonl(seq);
    h->ack_num = htonl(st->recv_next);
    h->flags = htons(DATA);
    h->window_size = htons(st->client_window_size);

    memcpy(buf + sizeof(struct sham_header), data, payload_len);

    if(sendto(sock, buf, total_len, 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr)) < 0) {
        perror("sendto data");
        free(buf);
        return -1;
    }

    log_event("SND DATA SEQ=%u LEN=%zu", seq, payload_len);

    struct UnackedPacket* p = &st->buffer[slot];
    p->data = buf; p->len = total_len; p->seq_start = seq; p->seq_end = seq + payload_len;
    p->in_use = 1; p->retransmissions = 0; gettimeofday(&p->sent_at, NULL);
    st->next_send_seq += payload_len; st->last_byte_sent = st->next_send_seq - 1;

    return 1;
}

static void maybe_retransmit(int sock, struct sockaddr_in* peer_addr,
                             struct ClientConnectionState* st) {
    struct timeval now;
    gettimeofday(&now, NULL);

    for (int i = 0; i < SHAM_WIN_SIZE; i++) {
        if (!st->buffer[i].in_use) continue;
        struct UnackedPacket* p = &st->buffer[i];
        long ms = (now.tv_sec - p->sent_at.tv_sec) * 1000L +
                  (now.tv_usec - p->sent_at.tv_usec) / 1000L;

        if (ms >= TIMEOUT) {
            log_event("TIMEOUT SEQ=%u", p->seq_start);

            if (st->server_window_size == 0) {
                continue;
            }

            if (sendto(sock, p->data, p->len, 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr)) < 0) {
                perror("retransmit");
                continue;
            }
            log_event("RETX DATA SEQ=%u LEN=%d", p->seq_start, p->len - (int)sizeof(struct sham_header));
            gettimeofday(&p->sent_at, NULL);
            p->retransmissions++;
        }
    }
}

static void send_standalone_ack(int sock, struct sockaddr_in* peer_addr,
                                struct ClientConnectionState* st) {
    update_client_window(st);
    char buf[sizeof(struct sham_header)];
    struct sham_header* h = (struct sham_header*)buf;
    uint32_t ack_num = st->recv_next;
    uint16_t window_size = st->client_window_size;

    h->seq_num = htonl(st->next_send_seq);
    h->ack_num = htonl(ack_num);
    h->flags = htons(ACK);
    h->window_size = htons(window_size);
    sendto(sock, buf, sizeof(buf), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
    log_event("SND ACK=%u WIN=%u", ack_num, window_size);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage:\n");
        fprintf(stderr, "  File Mode: %s <server_ip> <server_port> <input_file> <output_file_name> [loss_rate]\n", argv[0]);
        fprintf(stderr, "  Chat Mode: %s <server_ip> <server_port> --chat [loss_rate]\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char* peer_ip = argv[1];
    int peer_port = atoi(argv[2]);
    const char* input_filename = NULL;
    const char* output_filename = NULL;
    
    chat_mode = false;
    loss_rate = 0.0;
    
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--chat") == 0) {
            chat_mode = true;
            break;
        }
    }
    
    if (chat_mode) {
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--chat") != 0) {
                loss_rate = atof(argv[i]);
            }
        }
    } else {
        if (argc < 5) {
            fprintf(stderr, "Error: File mode requires <input_file> and <output_file_name>.\n");
            return EXIT_FAILURE;
        }
        input_filename = argv[3];
        output_filename = argv[4];
        if (argc > 5) {
            loss_rate = atof(argv[5]);
        }
    }

    if (loss_rate < 0.0 || loss_rate > 1.0) {
        fprintf(stderr, "Error: loss_rate must be a value between 0.0 and 1.0.\n");
        return EXIT_FAILURE;
    }

    client_logs = fopen("client_logs.txt", "w");
    if (client_logs == NULL) {
        perror("Could not open log file");
        return EXIT_FAILURE;
    }

    struct sockaddr_in peer_addr = {0};
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(peer_port);
    if (inet_pton(AF_INET, peer_ip, &(peer_addr.sin_addr)) <= 0) {
        perror("Invalid IP address");
        fclose(client_logs);
        return EXIT_FAILURE;
    }

    int udp_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_socket < 0) {
        perror("Socket creation failed");
        fclose(client_logs);
        return EXIT_FAILURE;
    }

    client_state_init(&client);

    if (!initiate_connection(udp_socket, (struct sockaddr*)&peer_addr, output_filename, &client)) {
        printf("Unable to establish connection with server\n");
        close(udp_socket);
        fclose(client_logs);
        return EXIT_FAILURE;
    }
    
    printf("Connection established with %s:%d\n", peer_ip, peer_port);
    printf("Mode: %s\n", chat_mode ? "Chat" : "File Transfer");
    printf("Packet Loss Rate: %.2f\n", loss_rate);

    // Placeholders for subsequent phases
    fclose(client_logs);
    close(udp_socket);
    return EXIT_SUCCESS;
}
