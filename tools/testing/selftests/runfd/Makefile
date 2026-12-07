# SPDX-License-Identifier: GPL-2.0-only
CFLAGS += -Wall -Wextra -pthread $(KHDR_INCLUDES)
TEST_GEN_PROGS := validate
LOCAL_HDRS := errata.h

include ../lib.mk

$(OUTPUT)/validate: errata.c
