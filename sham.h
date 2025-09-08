#ifndef SHAM_H
#define SHAM_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <sys/wait.h>
#include <fcntl.h> 
#include <stdbool.h>
#include <time.h>
#include <sys/time.h>

#define TIMEOUT 500 // in milliseconds
#define SHAM_WIN_SIZE 4
#define stdin_buffer_size 1000

struct sham_header {
    uint32_t seq_num;     // Sequence Number
    uint32_t ack_num;     // Acknowledgment Number
    uint16_t flags;        // Control flags (SYN, ACK, FIN)
    uint16_t window_size;  // Flow control window size
}; 

typedef enum {
    SYN,
    SYN_ACK,
    ACK,
    FIN,
    DATA,
    FIN_ACK = 6
} FLAGS; 

typedef enum {
    ESTABLISHED,
    FIN_WAIT_1,
    FIN_WAIT_2,
    CLOSE_WAIT,
    LAST_ACK,
    TIME_WAIT,
    CLOSED
} ConnectionState;

struct UnackedPacket {
    char* data;              // The actual packet data (header + payload)
    uint32_t seq_num;        // kept for backward compat
    int len;                 // Total bytes (header + payload)
    time_t time_sent;        // send time (original)
    int in_use;              // 0 = free, 1 = occupied
    uint32_t seq_start;      // first byte sequence number
    uint32_t seq_end;        // one past last byte
    struct timeval sent_at;  // precise send time for timeout
    int retransmissions;     // count retransmits
};

struct recv_buffer {   
    int seq_num;             // which byte this represents
    int size;                // packet size with header
    char* packet;            // the complete packet
    struct recv_buffer* next;
};

struct ClientConnectionState {
    uint32_t last_byte_acked;        // cumulative ACK (send_base)
    uint32_t last_byte_sent;         // last byte seq actually sent
    struct UnackedPacket buffer[12]; // circular window buffer
    ConnectionState state;
    time_t rto_timer;
    int duplicate_ack_count;
    uint16_t server_window_size;
    uint16_t client_window_size;
    uint32_t next_send_seq;          // next sequence number to assign
    uint32_t recv_next;              // next expected byte from peer
};

#endif // SHAM_H
