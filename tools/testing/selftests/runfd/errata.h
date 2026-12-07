/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RUNFD_ERRATA_H
#define RUNFD_ERRATA_H

#include <stdbool.h>
#include <stddef.h>

struct erratum {
	bool runfd;
	const char *category;
	const char *title;
	const char *url;
};

extern const struct erratum errata[];
extern const size_t nr_errata;

#endif
