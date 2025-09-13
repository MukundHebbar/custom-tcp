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

static void handle_incoming(int sock, struct sockaddr_in* peer_addr, struct ClientConnectionState* st);
static void chat_loop(int udp_socket, struct sockaddr_in* peer_addr);
static void initiate_termination(int udp_socket, struct sockaddr_in* peer_addr, struct ClientConnectionState* st);
static void handle_termination_request(int udp_socket, struct sockaddr_in* peer_addr, struct ClientConnectionState* st, struct sham_header* initial_fin);

static void handle_incoming(int sock, struct sockaddr_in* peer_addr, struct ClientConnectionState* st) {
    char buf[BUFFER_SIZE];
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&from, &flen);
    if (n < (int)sizeof(struct sham_header)) return;

    struct sham_header* h = (struct sham_header*)buf;
    uint16_t flags = ntohs(h->flags);
    uint32_t seq = ntohl(h->seq_num);
    uint32_t ack = ntohl(h->ack_num);

    uint16_t new_client_window = ntohs(h->window_size);
    
    if (flags == FIN || flags == FIN_ACK) {
        if (st->state == ESTABLISHED) {
            handle_termination_request(sock, peer_addr, st, h);
        }
        return;
    }
    if (st->client_window_size != new_client_window) {
        log_event("FLOW WIN UPDATE client_win=%u", new_client_window);
    }
    st->client_window_size = new_client_window;
    
    free_acked(st, ack);

    int data_len = n - (int)sizeof(struct sham_header);
    if ((flags == DATA || flags == (DATA | ACK)) && data_len > 0) {
        log_event("RCV DATA SEQ=%u LEN=%d", seq, data_len);

        if (seq == st->recv_next) {
            if (g_chat_mode) {
                char print_buf[data_len + 1];
                memcpy(print_buf, buf + sizeof(struct sham_header), data_len);
                print_buf[data_len] = '\0';
                printf("%s\n", print_buf);
            } else if (writefile) {
                fwrite(buf + sizeof(struct sham_header), 1, data_len, writefile);
            }
            st->recv_next += (uint32_t)data_len;

            while (recv_buf_head && recv_buf_head->seq_num == (int)st->recv_next) {
                struct recv_buffer *node = recv_buf_head;
                int p_len = node->size - (int)sizeof(struct sham_header);

                if (g_chat_mode) {
                    char print_buf[p_len + 1];
                    memcpy(print_buf, node->packet + sizeof(struct sham_header), p_len);
                    print_buf[p_len] = '\0';
                    printf("%s\n", print_buf);
                } else if (writefile) {
                    fwrite(node->packet + sizeof(struct sham_header), 1, p_len, writefile);
                }

                st->recv_next += (uint32_t)p_len;
                if (server_buffered_bytes >= (size_t)p_len) server_buffered_bytes -= (size_t)p_len;
                else server_buffered_bytes = 0;

                recv_buf_head = node->next;
                free(node->packet);
                free(node);
            }

            if (g_chat_mode) {
                fflush(stdout);
            } else if (writefile) {
                fflush(writefile);
            }
            send_standalone_ack(sock, peer_addr, st);

        } else if (seq > st->recv_next) {
            struct recv_buffer *it = recv_buf_head;
            bool duplicate = false;
            while (it) {
                if (it->seq_num == (int)seq) { duplicate = true; break; }
                it = it->next;
            }

            if (!duplicate) {
                size_t free_space = (SERVER_BUFSIZE > server_buffered_bytes) ? (SERVER_BUFSIZE - server_buffered_bytes) : 0;
                if ((size_t)data_len > free_space) {
                    log_event("DROP DATA SEQ=%u LEN=%d REASON=NoRecvBufferSpace", seq, data_len);
                } else {
                    struct recv_buffer *node = malloc(sizeof(*node));
                    node->packet = malloc(n);
                    if (node && node->packet) {
                        node->seq_num = (int)seq;
                        node->size = n;
                        memcpy(node->packet, buf, n);
                        if (!recv_buf_head || node->seq_num < recv_buf_head->seq_num) {
                            node->next = recv_buf_head;
                            recv_buf_head = node;
                        } else {
                            struct recv_buffer *prev = recv_buf_head;
                            while (prev->next && prev->next->seq_num < node->seq_num) prev = prev->next;
                            node->next = prev->next;
                            prev->next = node;
                        }
                        server_buffered_bytes += (size_t)data_len;
                    } else {
                        if (node) free(node);
                    }
                }
            }
            send_standalone_ack(sock, peer_addr, st);
        } else {
            send_standalone_ack(sock, peer_addr, st);
        }
    }
}

static void chat_loop(int udp_socket, struct sockaddr_in* peer_addr) {
    printf("=== Event loop started. Type /quit to exit ===\n");
    char line[BUFFER_SIZE];
    char waste_buffer[BUFFER_SIZE+100];
    
    while(1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_socket, &rfds);
        FD_SET(STDIN_FILENO, &rfds);
        int maxfd = (udp_socket > STDIN_FILENO ? udp_socket : STDIN_FILENO) + 1;

        struct timeval tv = { .tv_sec = TIMEOUT / 1000, .tv_usec = (TIMEOUT % 1000) * 1000 };

        int sel = select(maxfd, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            perror("select main loop");
            break;
        }
        
        if (sel == 0 || FD_ISSET(STDIN_FILENO, &rfds)) {
            while (stdin_buffer_len > 0) {
                const char* data_to_send = stdin_buffer[stdin_buffer_len - 1];
                int send_res = send_data_line(udp_socket, peer_addr, &server_state, data_to_send);
                if (send_res > 0) {
                    free(stdin_buffer[--stdin_buffer_len]);
                } else {
                    break;
                }
            }
        }

        if (sel > 0) {
            if (FD_ISSET(udp_socket, &rfds)) {
               if(bernoulli_trial(loss_rate)) {
                   struct sockaddr_in from;
                   socklen_t flen = sizeof(from);
                   int rn = recvfrom(udp_socket, waste_buffer, sizeof(waste_buffer), 0, (struct sockaddr*)&from, &flen);
                   if (rn >= (int)sizeof(struct sham_header)) {
                       struct sham_header *hdr = (struct sham_header*)waste_buffer;
                       uint16_t flags = ntohs(hdr->flags);
                       uint32_t seq = ntohl(hdr->seq_num);
                       const char *flag_str = "UNKNOWN";
                       switch (flags) {
                           case SYN: flag_str = "SYN"; break;
                           case SYN_ACK: flag_str = "SYN-ACK"; break;
                           case ACK: flag_str = "ACK"; break;
                           case FIN: flag_str = "FIN"; break;
                           case DATA: flag_str = "DATA"; break;
                           default: break;
                       }
                       log_event("DROP %s SEQ=%u", flag_str, seq);
                   } else {
                       log_event("DROP UNKNOWN SEQ=0");
                   }
               } else {
                   handle_incoming(udp_socket, peer_addr, &server_state);
               }
            }
            if (FD_ISSET(STDIN_FILENO, &rfds)) {
                if (!fgets(line, sizeof(line), stdin)) {
                    printf("EOF on stdin\n");
                    break;
                }
                size_t L = strlen(line);
                if (L > 0 && line[L-1] == '\n') line[L-1] = '\0';
                if (strcmp(line, "/quit") == 0) break;
                
                if (stdin_buffer_len < stdin_buffer_size) {
                    stdin_buffer[stdin_buffer_len++] = strdup(line);
                } else {
                    printf("Error: Chat input buffer full. Message dropped.\n");
                }
                while (stdin_buffer_len > 0) {
                    const char* data_to_send = stdin_buffer[stdin_buffer_len - 1];
                    int send_res = send_data_line(udp_socket, peer_addr, &server_state, data_to_send);
                    if (send_res > 0) {
                        free(stdin_buffer[--stdin_buffer_len]);
                    } else {
                        break;
                    }
                }
            }
        }
        if (sel == 0) {
            maybe_retransmit(udp_socket, peer_addr, &server_state);
        }
    }
    printf("Event loop ended.\n");
}

static void initiate_termination(int udp_socket, struct sockaddr_in* peer_addr, struct ClientConnectionState* st) {
    printf("Initiating connection termination...\n");

    struct sham_header fin_pkt;
    fin_pkt.seq_num = htonl(st->next_send_seq);
    fin_pkt.ack_num = htonl(st->recv_next);
    fin_pkt.flags = htons(FIN);
    fin_pkt.window_size = htons(st->server_window_size);

    sendto(udp_socket, &fin_pkt, sizeof(fin_pkt), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
    log_event("SND FIN SEQ=%u", st->next_send_seq);
    st->state = FIN_WAIT_1;

    for (int i = 0; i < 10; i++) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_socket, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = TIMEOUT * 1000 };

        if (select(udp_socket + 1, &rfds, NULL, NULL, &tv) > 0) {
            char rcv_buf[BUFFER_SIZE];
            int n = recvfrom(udp_socket, rcv_buf, sizeof(rcv_buf), 0, NULL, NULL);
            if (n < (int)sizeof(struct sham_header)) continue;
            
            struct sham_header* h = (struct sham_header*)rcv_buf;
            uint16_t flags = ntohs(h->flags);
            uint32_t seq = ntohl(h->seq_num);
            uint32_t ack = ntohl(h->ack_num);

            if (st->state == FIN_WAIT_1 && (flags == ACK || flags == FIN_ACK) && ack == st->next_send_seq + 1) {
                log_event("RCV ACK FOR FIN ACK=%u", ack);
                st->state = FIN_WAIT_2;
            }
            if (st->state == FIN_WAIT_2 && (flags == FIN || flags == FIN_ACK)) {
                log_event("RCV FIN SEQ=%u", seq);
                st->recv_next = seq + 1;
                printf("Connection terminated successfully.\n");
                send_standalone_ack(udp_socket, peer_addr, st);
                close(udp_socket);
                fclose(server_logs);
                exit(0);
            }
        } else {
            if (st->state == FIN_WAIT_1) {
                log_event("TIMEOUT waiting for FIN-ACK, resending FIN");
                sendto(udp_socket, &fin_pkt, sizeof(fin_pkt), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
            }
        }
    }

    fprintf(stderr, "Termination handshake failed.\n");
    close(udp_socket);
    fclose(server_logs);
    exit(1);
}

static void handle_termination_request(int udp_socket, struct sockaddr_in* peer_addr, struct ClientConnectionState* st, struct sham_header* initial_fin) {
    printf("Peer initiated connection termination...\n");
    
    uint32_t fin_seq = ntohl(initial_fin->seq_num);
    log_event("RCV FIN SEQ=%u", fin_seq);
    st->recv_next = fin_seq + 1;
    send_standalone_ack(udp_socket, peer_addr, st);
    st->state = CLOSE_WAIT;

    struct sham_header fin_pkt;
    st->next_send_seq++;
    fin_pkt.seq_num = htonl(st->next_send_seq);
    fin_pkt.ack_num = htonl(st->recv_next);
    fin_pkt.flags = htons(FIN);
    fin_pkt.window_size = htons(st->server_window_size);
    sendto(udp_socket, &fin_pkt, sizeof(fin_pkt), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
    log_event("SND FIN SEQ=%u", st->next_send_seq);
    st->state = LAST_ACK;

    for (int i = 0; i < 10; i++) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(udp_socket, &rfds);
        struct timeval tv = { .tv_sec = 0, .tv_usec = TIMEOUT * 1000 };

        if (select(udp_socket + 1, &rfds, NULL, NULL, &tv) > 0) {
            char rcv_buf[BUFFER_SIZE];
            int n = recvfrom(udp_socket, rcv_buf, sizeof(rcv_buf), 0, NULL, NULL);
            if (n < (int)sizeof(struct sham_header)) continue;

            struct sham_header* h = (struct sham_header*)rcv_buf;
            if (ntohs(h->flags) == ACK && ntohl(h->ack_num) == st->next_send_seq + 1) {
                log_event("RCV FINAL ACK ACK=%u", ntohl(h->ack_num));
                printf("Connection terminated successfully.\n");
                close(udp_socket);
                fclose(server_logs);
                exit(0);
            }
        } else {
            log_event("TIMEOUT waiting for final ACK, resending FIN");
            sendto(udp_socket, &fin_pkt, sizeof(fin_pkt), 0, (struct sockaddr*)peer_addr, sizeof(*peer_addr));
        }
    }
    fprintf(stderr, "Termination handshake failed (no final ACK).\n");
    close(udp_socket);
    fclose(server_logs);
    exit(1);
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

    chat_loop(udp_rx_socket, &peer);
    initiate_termination(udp_rx_socket, &peer, &server_state);

    if (!g_chat_mode && writefile) {
        fclose(writefile);
    }
    close(udp_rx_socket);
    fclose(server_logs);
    return EXIT_SUCCESS;
}
