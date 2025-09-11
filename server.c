#include "sham.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>

FILE* writefile = NULL;
FILE* server_logs = NULL;
bool g_chat_mode = false;
double loss_rate = 0.0;
static char received_filename[512] = {0};

#define BUFFER_SIZE 1400
#define SERVER_BUFSIZE 8192

char* stdin_buffer[1000];
int stdin_buffer_len = 0;
struct recv_buffer* recv_buf_head = NULL;

static struct ClientConnectionState server_state;
static size_t server_buffered_bytes = 0;

int bernoulli_trial(double probability) {
    double rand_num = (double)rand() / RAND_MAX;
    return (rand_num < probability) ? 1 : 0;
}

static void log_event(const char* format, ...) {
    if (!server_logs) return;

    char time_buffer[100];
    struct timeval tv;
    gettimeofday(&tv, NULL);
    strftime(time_buffer, sizeof(time_buffer), "%Y-%m-%d %H:%M:%S", localtime(&tv.tv_sec));

    fprintf(server_logs, "[%s.%06ld] [LOG] ", time_buffer, tv.tv_usec);

    va_list args;
    va_start(args, format);
    vfprintf(server_logs, format, args);
    va_end(args);

    fprintf(server_logs, "\n");
    fflush(server_logs);
}

static void server_state_init(struct ClientConnectionState* st) {
    memset(st, 0, sizeof(*st));
    st->next_send_seq = 1;
    st->last_byte_acked = 0;
    st->recv_next = 1;
    st->server_window_size = SERVER_BUFSIZE;
    st->client_window_size = 1024; // Default before handshake
    st->state = ESTABLISHED;
    for(int i = 0; i < SHAM_WIN_SIZE; i++) st->buffer[i].in_use = 0;
}

bool initiate_connection(int udp_socket, struct sockaddr* peer, struct ClientConnectionState* st) {
    char buf[BUFFER_SIZE];
    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    
    printf("Waiting for client connection...\n");
    int n = recvfrom(udp_socket, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fromlen);
    if (n < (int)sizeof(struct sham_header)) {
        perror("recvfrom (handshake)");
        return false;
    }
    
    struct sham_header *in = (struct sham_header*)buf;
    uint16_t in_flags = ntohs(in->flags);
    uint32_t client_seq = ntohl(in->seq_num);
    uint16_t client_win = ntohs(in->window_size);
    
    if (in_flags != SYN) {
        fprintf(stderr, "Handshake error: expected SYN\n");
        return false;
    }
    log_event("RCV SYN SEQ=%u WIN=%u", client_seq, client_win);
    
    if (peer) memcpy(peer, &from, sizeof(from));
    st->client_window_size = client_win;
    
    uint32_t server_seq = (uint32_t)(time(NULL) % 10000) + 1;
    struct sham_header out;
    out.seq_num = htonl(server_seq);
    out.ack_num = htonl(client_seq + 1);
    out.flags = htons(SYN_ACK);
    out.window_size = htons(SERVER_BUFSIZE);
    
    const int max_retries = 5;
    for (int attempt = 0; attempt < max_retries; ++attempt) {
        sendto(udp_socket, &out, sizeof(out), 0, (struct sockaddr*)&from, fromlen);
        if (attempt == 0) {
            log_event("SND SYN-ACK SEQ=%u ACK=%u", server_seq, client_seq + 1);
        }
    
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_socket, &rfds);
        struct timeval tv = { .tv_sec = TIMEOUT / 1000, .tv_usec = (TIMEOUT % 1000) * 1000 };
        int sel = select(udp_socket + 1, &rfds, NULL, NULL, &tv);
        if (sel <= 0) {
            log_event("TIMEOUT waiting for ACK for SYN");
            continue;
        }
    
        int rn = recvfrom(udp_socket, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fromlen);
        if (rn < (int)sizeof(struct sham_header)) continue;
        struct sham_header *resp = (struct sham_header*)buf;
        uint16_t rflags = ntohs(resp->flags);
        uint32_t rack = ntohl(resp->ack_num);
    
        if (rflags == ACK && rack == server_seq + 1) {
            printf("Handshake complete.\n");
            log_event("RCV ACK FOR SYN ACK=%u", rack);
            st->client_window_size = ntohs(resp->window_size);

            if (!g_chat_mode) {
                received_filename[0] = '\0';
                const int fname_retries = max_retries;
                bool got_fname = false;
                for (int a = 0; a < fname_retries; ++a) {
                    fd_set rf2;
                    FD_ZERO(&rf2);
                    FD_SET(udp_socket, &rf2);
                    struct timeval tv2 = { .tv_sec = TIMEOUT / 1000, .tv_usec = (TIMEOUT % 1000) * 1000 };
                    int sel2 = select(udp_socket + 1, &rf2, NULL, NULL, &tv2);
                    if (sel2 <= 0) {
                        log_event("TIMEOUT waiting for FILENAME");
                        continue;
                    }
                    int rn2 = recvfrom(udp_socket, buf, sizeof(buf), 0, (struct sockaddr*)&from, &fromlen);
                    if (rn2 < (int)sizeof(struct sham_header)) continue;
                    struct sham_header* fh = (struct sham_header*)buf;
                    uint16_t fflags = ntohs(fh->flags);
                    int data_len = rn2 - (int)sizeof(struct sham_header);
                    if ((fflags == DATA || fflags == (DATA | ACK)) && data_len > 0) {
                        int copy_len = data_len < (int)sizeof(received_filename)-1 ? data_len : (int)sizeof(received_filename)-1;
                        memcpy(received_filename, buf + sizeof(struct sham_header), copy_len);
                        received_filename[copy_len] = '\0';
                        log_event("RCV FNAME SEQ=%u LEN=%d NAME=%s", ntohl(fh->seq_num), data_len, received_filename);

                        struct sham_header ackh;
                        ackh.seq_num = htonl(server_seq);
                        ackh.ack_num = htonl(ntohl(fh->seq_num) + (uint32_t)data_len);
                        ackh.flags = htons(ACK);
                        ackh.window_size = htons(SERVER_BUFSIZE);
                        if (sendto(udp_socket, &ackh, sizeof(ackh), 0, (struct sockaddr*)&from, fromlen) < 0) {
                            perror("sendto (ACK for filename)");
                            return false;
                        }
                        log_event("SND ACK FOR FNAME ACK=%u", ntohl(ackh.ack_num));
                        got_fname = true;
                        break;
                    }
                }
                if (!got_fname) {
                    fprintf(stderr, "Handshake failed: no filename received after retries\n");
                    return false;
                }
            }

            if (peer) memcpy(peer, &from, sizeof(from));
            return true;
        }
    }
    fprintf(stderr, "Handshake failed.\n");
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
    bool new_ack = ack_num > st->last_byte_acked;
    for(int i = 0; i < SHAM_WIN_SIZE; i++) {
        if(st->buffer[i].in_use && st->buffer[i].seq_end <= ack_num) {
            free(st->buffer[i].data);
            st->buffer[i].data = NULL;
            st->buffer[i].in_use = 0;
        }
    }
    if (new_ack) {
        log_event("RCV ACK=%u", ack_num);
        st->last_byte_acked = ack_num;
    }
}

static void send_standalone_ack(int sock, struct sockaddr_in* peer_addr, struct ClientConnectionState* st) {
    char buf[sizeof(struct sham_header)];
    struct sham_header* h = (struct sham_header*)buf;
    size_t free_space = (SERVER_BUFSIZE > server_buffered_bytes) ? (SERVER_BUFSIZE - server_buffered_bytes) : 0;
    st->server_window_size = (free_space > 0xFFFF) ? 0xFFFF : (uint16_t)free_space;
    
    uint32_t ack_num = st->recv_next;
    uint16_t window_size = st->server_window_size;

    h->seq_num = htonl(st->next_send_seq);
    h->ack_num = htonl(ack_num);
    h->flags = htons(ACK);
    h->window_size = htons(window_size);
    sendto(sock, buf, sizeof(buf), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
    log_event("SND ACK=%u WIN=%u", ack_num, window_size);
}

static int send_data_line(int sock, struct sockaddr_in* peer_addr,
                          struct ClientConnectionState* st, const char* line) {
    if(window_full(st)) return 0;
    size_t payload_len = strlen(line);
    if(payload_len == 0) return 0;
    if(payload_len > (BUFFER_SIZE - sizeof(struct sham_header)))
        payload_len = BUFFER_SIZE - sizeof(struct sham_header);

    uint32_t bytes_in_flight = 0;
    if (st->last_byte_sent >= st->last_byte_acked)
        bytes_in_flight = st->last_byte_sent - st->last_byte_acked;
    if (bytes_in_flight + (uint32_t)payload_len > st->client_window_size) return 0;

    size_t free_space = (SERVER_BUFSIZE > server_buffered_bytes) ? (SERVER_BUFSIZE - server_buffered_bytes) : 0;
    st->server_window_size = (free_space > 0xFFFF) ? 0xFFFF : (uint16_t)free_space;

    int slot = -1;
    for(int i=0; i<SHAM_WIN_SIZE; i++) if(!st->buffer[i].in_use){ slot=i; break; }
    if(slot == -1) return 0;

    int total_len = sizeof(struct sham_header) + (int)payload_len;
    char* buf = (char*)malloc(total_len);
    if(!buf) return -1;

    struct sham_header* h = (struct sham_header*)buf;
    uint32_t seq = st->next_send_seq;
    h->seq_num = htonl(seq);
    h->ack_num = htonl(st->recv_next);
    h->flags = htons(DATA);
    h->window_size = htons(st->server_window_size);
    memcpy(buf + sizeof(struct sham_header), line, payload_len);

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

static void maybe_retransmit(int sock, struct sockaddr_in* peer_addr, struct ClientConnectionState* st) {
    struct timeval now;
    gettimeofday(&now, NULL);
    for (int i = 0; i < SHAM_WIN_SIZE; i++) {
        if (!st->buffer[i].in_use) continue;
        struct UnackedPacket* p = &st->buffer[i];
        long ms = (now.tv_sec - p->sent_at.tv_sec) * 1000L + (now.tv_usec - p->sent_at.tv_usec) / 1000L;
        if (ms >= TIMEOUT) {
            log_event("TIMEOUT SEQ=%u", p->seq_start);
            sendto(sock, p->data, p->len, 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
            log_event("RETX DATA SEQ=%u LEN=%d", p->seq_start, p->len - (int)sizeof(struct sham_header));
            gettimeofday(&p->sent_at, NULL);
            p->retransmissions++;
        }
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <listen-ip> <port> [--chat] [loss_rate]\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char* listen_ip = argv[1];
    int server_port = atoi(argv[2]);
    
    g_chat_mode = false;
    loss_rate = 0.0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--chat") == 0) {
            g_chat_mode = true;
        } else {
            loss_rate = atof(argv[i]);
        }
    }
    
    if (loss_rate < 0.0 || loss_rate > 1.0) {
        fprintf(stderr, "Error: loss_rate must be a value between 0.0 and 1.0.\n");
        return EXIT_FAILURE;
    }

    server_logs = fopen("server_logs.txt", "w");
    if (server_logs == NULL) {
        perror("Could not open log file");
        return EXIT_FAILURE;
    }

    srand(time(NULL));

    struct sockaddr_in my_addr;
    memset(&my_addr, 0, sizeof(my_addr));
    my_addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, listen_ip, &my_addr.sin_addr) <= 0) {
        perror("Invalid listen IP");
        fclose(server_logs);
        return EXIT_FAILURE;
    }
    my_addr.sin_port = htons(server_port);

    int udp_rx_socket = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_rx_socket < 0) {
        perror("Failed to create socket");
        fclose(server_logs);
        return EXIT_FAILURE;
    }

    if (bind(udp_rx_socket, (struct sockaddr*)&my_addr, sizeof(my_addr)) < 0) {
        perror("Failed to bind socket");
        close(udp_rx_socket);
        fclose(server_logs);
        return EXIT_FAILURE;
    }

    printf("Server listening on %s:%d\n", listen_ip, server_port);

    server_state_init(&server_state);

    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    if (!initiate_connection(udp_rx_socket, (struct sockaddr*)&peer, &server_state)) {
        close(udp_rx_socket);
        fclose(server_logs);
        return EXIT_FAILURE;
    }
    
    if (!g_chat_mode) {
        const char* fname_to_use = (received_filename[0] != '\0') ? received_filename : "received_output_file.dat";
        writefile = fopen(fname_to_use, "wb");
        if (writefile == NULL) {
            perror("Failed to open output file for writing");
            close(udp_rx_socket);
            fclose(server_logs);
            return EXIT_FAILURE;
        }
        printf("File mode active. Writing incoming data to '%s'\n", fname_to_use);
    } else {
        printf("Chat mode active. Incoming data will be printed to terminal.\n");
    }

    // Placeholders for subsequent phases
    if (!g_chat_mode && writefile) {
        fclose(writefile);
    }
    close(udp_rx_socket);
    fclose(server_logs);
    return EXIT_SUCCESS;
}
