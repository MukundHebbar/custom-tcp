# Custom TCP over UDP

This project implements a custom reliable transport protocol (similar to TCP) over raw UDP sockets in C. It supports flow control, sliding window transmission, retransmissions on timeouts, and connection establishment/termination handshakes. It can be run in two modes: Chat mode and File Transfer mode.

## Compilation

To compile both client and server binaries, run:
```bash
make
```

To remove the compiled binaries and object files:
```bash
make clean
```

---

## How to Run

### 1. Chat Mode
Enables bidirectional interactive text chat between the client and server.

* **Start the Server:**
  ```bash
  ./server <listen-ip> <port> --chat [loss_rate]
  ```
  Example:
  ```bash
  ./server 127.0.0.1 8080 --chat 0.05
  ```

* **Start the Client:**
  ```bash
  ./client <server-ip> <server-port> --chat [loss_rate]
  ```
  Example:
  ```bash
  ./client 127.0.0.1 8080 --chat 0.05
  ```

*To exit chat mode, type `/quit` on either terminal.*

### 2. File Transfer Mode
Enables unidirectional transfer of a file from the client to the server.

* **Start the Server:**
  ```bash
  ./server <listen-ip> <port> [loss_rate]
  ```
  Example:
  ```bash
  ./server 127.0.0.1 8080 0.10
  ```

* **Start the Client:**
  ```bash
  ./client <server-ip> <server-port> <input_file> <output_file_name> [loss_rate]
  ```
  Example:
  ```bash
  ./client 127.0.0.1 8080 my_document.pdf received_document.pdf 0.10
  ```

---

## Arguments
- `<listen-ip>` / `<server-ip>`: IP address (e.g. `127.0.0.1`).
- `<port>` / `<server-port>`: Port number to use (e.g. `8080`).
- `[loss_rate]`: Optional float between `0.0` and `1.0` representing simulated packet loss rate.
- `<input_file>`: Path to the local file to send.
- `<output_file_name>`: Name of the file that the server will save the received data to.
