// S05 spike receiver (bn-q77e), part of the fixture. Throwaway. Root, not enrolled, in a cgroup of its own:
// binds UDP 127.0.0.1:7001 and :7002 and writes one line per datagram it receives to the file given as argv[1]:
// "R port=P len=N from=SPORT payload=TEXT". The payload carries the sender's self-reported pidfs and a counter;
// what arrived, and on which port, is the delivery truth for the datagram tests. SIGTERM ends it; it prints how
// many it dropped per socket (SO_RXQ_OVFL).
#include "util.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>

static volatile sig_atomic_t stop;
static void on_term(int s)
{
	(void)s;
	stop = 1;
}

int main(int argc, char **argv)
{
	if (argc < 2)
		return 2;
	FILE *f = fopen(argv[1], "we");
	if (!f)
		return 3;
	setvbuf(f, NULL, _IOLBF, 0);
	signal(SIGTERM, on_term);
	int s[2], ports[2] = {7001, 7002};
	for (int i = 0; i < 2; i++) {
		s[i] = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		int big = 8 << 20, one = 1;
		setsockopt(s[i], SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
		setsockopt(s[i], SOL_SOCKET, SO_RXQ_OVFL, &one, sizeof one);
		struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(ports[i])};
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(s[i], (struct sockaddr *)&a, sizeof a)) {
			fprintf(f, "R SETUP-FAIL port=%d errno=%d\n", ports[i], errno);
			return 4;
		}
	}
	fprintf(f, "R READY\n");
	printf("R READY\n");
	fflush(stdout);
	uint32_t drops[2] = {0, 0};
	while (!stop) {
		struct pollfd p[2] = {{s[0], POLLIN, 0}, {s[1], POLLIN, 0}};
		if (poll(p, 2, 50) <= 0)
			continue;
		for (int i = 0; i < 2; i++) {
			while (p[i].revents & POLLIN) {
				char buf[512];
				union {
					char b[CMSG_SPACE(sizeof(uint32_t))];
					struct cmsghdr al;
				} cm;
				struct sockaddr_in from;
				struct iovec iov = {buf, sizeof buf - 1};
				struct msghdr mh = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov, .msg_iovlen = 1,
						    .msg_control = cm.b, .msg_controllen = sizeof cm.b};
				ssize_t n = recvmsg(s[i], &mh, MSG_DONTWAIT);
				if (n < 0)
					break;
				for (struct cmsghdr *h = CMSG_FIRSTHDR(&mh); h; h = CMSG_NXTHDR(&mh, h))
					if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SO_RXQ_OVFL)
						memcpy(&drops[i], CMSG_DATA(h), sizeof(uint32_t));
				buf[n] = 0;
				for (char *c = buf; *c; c++)
					if (*c == ' ' || *c == '\n')
						*c = '_';
				fprintf(f, "R port=%d len=%zd from=%d payload=%s\n", ports[i], n, ntohs(from.sin_port), buf);
			}
		}
	}
	fprintf(f, "R END drops7001=%u drops7002=%u\n", drops[0], drops[1]);
	fclose(f);
	return 0;
}
