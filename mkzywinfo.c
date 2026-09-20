// SPDX-License-Identifier: GPL-2.0-only
/*
 * mkzyfwinfo - create zyfwinfo blobs for zyloader
 *
 * Copyright (C) 2025 Bjørn Mork <bjorn@mork.no>
 */
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libkern/OSByteOrder.h>
#define htole16(x) OSSwapHostToLittleInt16(x)
#define htole32(x) OSSwapHostToLittleInt32(x)
#else
#include <endian.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>
#include <inttypes.h>

/* GPL dumps often include a docs_zyxel/Zyxel_Model_ID_and_Firmware_version.xlsx file listing modelids

   some of these are defined in src/zytrx.c:

        { "MT7621A", "NR7101", 0x07010001 },
        { "MT7621A", "LTE3301-PLUS", 0x03030001  },
        { "MT7621A", "LTE5398-M904", 0x05030908 },
        { "MT7621A", "LTE7490-M904", 0x07040900 },

	We can add

	WE4600-01 => 0x4a56,
	EE4600-00 => 0x4a54,
	WX5600-T0 => 0x4a00,


Note that the model id is reported as part of the "Other Feature Bits", and that
Firmware Version and checksums appear to be copied from the zyfwinfo partition:

	ZHAL> atsh
Firmware Version       : OpenWrt-test3
Bootbase Version       : V3.2 | 11/17/2025 14:16:25
Vendor Name            : ZYXEL Communication Corp
Product Model          : WE4600-01
Serial Number          : redacted
First MAC Address      : redacted
Last MAC Address       : redacted
MAC Address Quantity   : 08
Default Country Code   : 00
Boot Module Debug Flag : 00
RootFS      Checksum   : 00000000
Kernel      Checksum   : 00006e3a
Main Feature Bits      : 00
Other Feature Bits     : 
420282b8: 040a0506 ffffffff 00000000 00000000
420282c8: ffffffff ffffffff ffffffff

Or from U-Boot env:

root@OpenWrt:~# fw_printenv FeatureBits
FeatureBits=040A0506ffffffff0000000000000000ffffffffffffffffffffffffa2f7

*/

#define ZYFWINFO_MAGIC		0x5a595845 /* "ZYXE" */
#define ZYFWINFO_VERSION	2
static struct zyfwinfo_t {
	uint32_t magic;		// "ZYXE"
	uint16_t version;	// 0x0002
	uint16_t sequence;	// 0 or 1
	uint16_t hdrsize;	// 256  or is this "blocksize": "256kB" from the json metadata?
	uint8_t  buildinfo[10];	// 01 00 00  MM dd yy/100, yy%100  hh mm ss
	char     productname[32]; // E4600-00
	char     intfwver[30];	// V6.70(ACMW.0)b5_1121
	char     extfwver[30];	// V6.70(ACMW.0)b5_1121
	uint16_t kernelchksum;
	uint16_t rootfschksum;
	uint8_t  modelid[4];	// 04 0a 05 06
	uint32_t kernelsize;
	uint32_t rootfssize;
	char     pad[126];
	uint16_t hdrchksum;
} __attribute__ ((packed)) zyfwinfo;

static uint16_t chksum(const unsigned char *buf, size_t len)
{
	uint32_t crc = 0;

	for (; len; len--, buf++)
		crc += *buf;
	crc = (crc >> 16) + (crc & 0xffff);

	return (uint16_t)crc;
}

static uint8_t bcd(uint8_t d)
{
	return (d / 10 << 4) + d % 10;
}

static void buildinfo(time_t time)
{
	struct tm *t = gmtime(&time);

	zyfwinfo.buildinfo[0] = 1;
	zyfwinfo.buildinfo[1] = 0;
	zyfwinfo.buildinfo[2] = 0;
	zyfwinfo.buildinfo[3] = bcd(t->tm_mon + 1);
	zyfwinfo.buildinfo[4] = bcd(t->tm_mday);
	zyfwinfo.buildinfo[5] = bcd((t->tm_year + 1900) / 100);
	zyfwinfo.buildinfo[6] = bcd((t->tm_year + 1900) % 100);
	zyfwinfo.buildinfo[7] = bcd(t->tm_hour);
	zyfwinfo.buildinfo[8] = bcd(t->tm_min);
	zyfwinfo.buildinfo[9] = bcd(t->tm_sec);
}

/* from image metadata:

  "zyfwinfo": {
    "product_name": "WE4600-01",
    "model_id": "4A56",
    "fw_ver": "V6.70(ACQQ.0)b4",
    "extfw_ver": "V6.70(ACQQ.0)b4",
    "build_date": "11/04/2025",
    "build_time": "00:29:31",
    "kernel_chksum": "0x08cd",
    "rootfs_chksum": "0x3032",
    "blocksize": "256kB"
  },
*/
static void jsdump(void)
{
	printf("{ \"product_name\": \"%s\",", zyfwinfo.productname);
	printf(" \"model_id\": \"%04hX\",", (zyfwinfo.modelid[0] << 12) + (zyfwinfo.modelid[1] << 8) + (zyfwinfo.modelid[2] << 4) + zyfwinfo.modelid[3]);
	printf(" \"fw_ver\": \"%s\",", zyfwinfo.intfwver);
	printf("\"extfw_ver\": \"%s\",", zyfwinfo.extfwver);
	printf("\"build_date\": \"%02x/%02x/%02x%02x\", ", zyfwinfo.buildinfo[3], zyfwinfo.buildinfo[4], zyfwinfo.buildinfo[5], zyfwinfo.buildinfo[6]);
	printf("\"build_time\": \"%02x:%02x:%02x\", ", zyfwinfo.buildinfo[7], zyfwinfo.buildinfo[8], zyfwinfo.buildinfo[9]);
	printf("\"kernel_chksum\": \"0x%04hx\", ", zyfwinfo.kernelchksum);
	printf("\"rootfs_chksum\": \"0x%04hx\", ", zyfwinfo.rootfschksum);
	printf("\"blocksize\": \"%ukB\" }", zyfwinfo.hdrsize);
}

static void usage(const char *name)
{
	fprintf(stderr, "Usage:\t%s [-...]\n\n\
Example: %s -p XX1234-00\n\n\
\twhere:\n\
\t[-n] sequence number (default: '0')\n\
\t[-t] buildtime (unix epoch, default: now)\n\
\t[-s] firmware version string (e.g. 'V6.70(ACMW.0)'\n\
\t[-k] kernel image (filename)\n\
\t[-r] rootfs image (filename)\n\
\t[-p] product name (e.g 'NR7101' or 'VMG8825-B50B')\n\
\t[-m] model id (e.g. '0x7101' or '0x454a')\n\
\t[-z] zyfwinfo filename (default: 'zyfwinfo'))\n\
\t[-h] help\n", name, name);
	exit(EXIT_FAILURE);
}

static void errexit(const char *msg)
{
	fprintf(stderr, "ERR: %s: %s\n", msg, strerror(errno));
	exit(EXIT_FAILURE);
}

static void *map_input(const char *name, size_t *len)
{
	struct stat stat;
	void *mapped;
	int fd;

	fd = open(name, O_RDONLY);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &stat) < 0) {
		close(fd);
		return NULL;
	}
	*len = stat.st_size;
	mapped = mmap(NULL, stat.st_size, PROT_READ, MAP_SHARED, fd, 0);
	if (close(fd) < 0) {
		(void) munmap(mapped, stat.st_size);
		return NULL;
	}
	return mapped;
}

int main(int argc, char **argv)
{
	char *outfile = "zyfwinfo";
	void *input_file;
	size_t len;
	int c;

	/* initial defaults */
	zyfwinfo.magic = htole32(ZYFWINFO_MAGIC);
	zyfwinfo.version = htole16(ZYFWINFO_VERSION);
	zyfwinfo.hdrsize = htole16(sizeof(zyfwinfo));

	while ((c = getopt(argc, argv, "n:t:s:k:r:p:m:z:h")) != -1) {
		switch (c) {
		case 'n':
			zyfwinfo.sequence = htole16(strtoul(optarg, NULL, 10));
			break;
		case 't':
			buildinfo(strtoul(optarg, NULL, 10));
			break;
		case 's':
			strncpy((char *)&zyfwinfo.intfwver, optarg, sizeof(zyfwinfo.intfwver));
			strncpy((char *)&zyfwinfo.extfwver, optarg, sizeof(zyfwinfo.extfwver));
			break;
		case 'k':
			input_file = map_input(optarg, &len);
			if (!input_file)
				errexit(optarg);
			zyfwinfo.kernelsize = htole32(len);
			zyfwinfo.kernelchksum = htole16(chksum(input_file, len));
			munmap(input_file, len);
			break;
		case 'r':
			input_file = map_input(optarg, &len);
			if (!input_file)
				errexit(optarg);
			zyfwinfo.rootfssize = htole32(len);
			zyfwinfo.rootfschksum = htole16(chksum(input_file, len));
			munmap(input_file, len);
			break;
		case 'p':
			strncpy((char *)&zyfwinfo.productname, optarg, sizeof(zyfwinfo.productname));
			break;
		case 'm':
			unsigned long id = strtoul(optarg, NULL, 0);

			zyfwinfo.modelid[0] = (id >> 12) & 0xf;
			zyfwinfo.modelid[1] = (id >> 8) & 0xf;
			zyfwinfo.modelid[2] = (id >> 4) & 0xf;
			zyfwinfo.modelid[3] = id & 0xf;
			break;
		case 'z':
			outfile = optarg;
			break;
		case 'h':
		default:
			usage(argv[0]);
		}
	}

	/* never overwrite -  read the old file instead */
	input_file = map_input(outfile, &len);
	if (input_file) {
		memcpy(&zyfwinfo, input_file, sizeof(zyfwinfo));
		munmap(input_file, len);
	} else {
		int fdout = open(outfile, O_WRONLY | O_CREAT, 0644);

		if (fdout < 0)
			errexit(outfile);
		if (!zyfwinfo.buildinfo[0])
			buildinfo(time(NULL));	/* use now as default buildtime */
		zyfwinfo.hdrchksum = htole16(chksum((unsigned char *)&zyfwinfo, sizeof(zyfwinfo) - sizeof(zyfwinfo.hdrchksum)));
		write(fdout, &zyfwinfo, sizeof(zyfwinfo));
		close(fdout);
	}

	jsdump();
	return 0;
}
