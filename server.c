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
