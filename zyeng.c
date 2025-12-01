// SPDX-License-Identifier: GPL-2.0-only
/*
 * zyeng - a stripped down zycast, setting only the EngDebugFlag
 *
 * Copyright (C) 2025 Bjørn Mork <bjorn@mork.no>
 */
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DEST_ADDR "225.0.0.0"
#define DEST_PORT 5631
#define BIT(nr) (1 << (nr))

struct zycast_t {
	unsigned char magic[4];
	uint16_t chksum;
	uint32_t pid;
	uint32_t plen;
	uint32_t flen;
	uint16_t unusedbits;
	unsigned char type;
	unsigned char images;
	char cc[2];
	unsigned char flags;
	char reserved[7];	/* 5 bytes in the original protocol variant */
	char empty[0x400];	/* dummy file data - must be at least one chunk */
} __attribute__ ((packed)) hdr = {
	.magic = "zyx",
#if __BYTE_ORDER == __LITTLE_ENDIAN
	.plen  = 0x00040000,
	.flen  = 0x00040000,
#else
	.plen  = 0x400,
	.flen  = 0x400,
#endif
	.type  = BIT(3), /* rom-d? */
	.images= BIT(3),
	.flags = BIT(0) /* FLAG_SET_DEBUG */
};

static bool exiting;

static void sig_handler(int signo)
{
	if (signo == SIGINT)
		exiting = true;
}

int main(int argc, char **argv)
{
	const struct sockaddr_in dest = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = inet_addr(DEST_ADDR),
		.sin_port = htons(DEST_PORT),
	};
	int fd = -1;

	if (argc != 2 || argv[1][0] == '-') {
		fprintf(stderr, "Usage: %s interface\n", argv[0]);
		exit(EXIT_FAILURE);
	}
	if (signal(SIGINT, sig_handler) == SIG_ERR)
		goto err;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&dest, sizeof(dest)) < 0)
		goto err;
	if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,  argv[1], strlen(argv[1])) < 0)
		goto err;

	fprintf(stderr, "Press Ctrl+C to stop\n");
	while (!exiting) {
		if (send(fd, &hdr, sizeof(hdr), MSG_DONTROUTE) < 0)
			goto err;
		sleep(1);
	};

	if (fd >= 0)
		close(fd);

	return EXIT_SUCCESS;

err:
	perror(NULL);
	exit(EXIT_FAILURE);
}
