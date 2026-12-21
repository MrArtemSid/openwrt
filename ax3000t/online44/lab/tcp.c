#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ok(x) do { if ((x) < 0) { perror(#x); return 1; } } while (0)

int main(int argc, char **argv) {
  if (argc != 6)
    return 4;
  int fd = socket(AF_INET6, SOCK_STREAM, 0), one = 1;
  ok(fd);
  int server = !strcmp(argv[1], "server");
  struct sockaddr_in6 src = {.sin6_family = AF_INET6, .sin6_port = htons(atoi(argv[4]))};
  struct sockaddr_in6 dst = {.sin6_family = AF_INET6, .sin6_port = htons(atoi(argv[5]))};
  if (inet_pton(AF_INET6, argv[2], &src.sin6_addr) != 1 ||
      inet_pton(AF_INET6, argv[3], &dst.sin6_addr) != 1)
    return 5;
  ok(bind(fd, (void *)(server ? &dst : &src), sizeof src));
  if (server) {
    ok(listen(fd, 1));
    puts("LISTENING");
    fflush(stdout);
    fd = accept(fd, NULL, NULL);
    ok(fd);
  } else {
    ok(connect(fd, (void *)&dst, sizeof dst));
  }
  ok(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
  char block[4096], recvbuf[4096];
  for (int i = 0; i < 500; i++) {
    // Freeze both endpoints between complete request/reply pairs for sampling.
    if (!server && (i == 64 || i == 464)) {
      printf("PAUSE-%d\n", i);
      fflush(stdout);
      if (getchar() != '\n')
        return 6;
    }
    for (int j = 0; j < 2; j++) {
      memset(block, i + j * 73, sizeof block);
      memcpy(block, &i, sizeof i);
      if (j == server) {
        if (send(fd, block, sizeof block, 0) != sizeof block)
          return 2;
      } else if (recv(fd, recvbuf, sizeof recvbuf, MSG_WAITALL) != sizeof recvbuf ||
                 memcmp(block, recvbuf, sizeof block)) {
        return 3;
      }
    }
  }
  ok(shutdown(fd, SHUT_WR));
  if (recv(fd, recvbuf, 1, 0) != 0)
    return 7;
  printf("DATA-OK %zu bytes per direction\n", 500 * sizeof block);
  close(fd);
  return 0;
}
