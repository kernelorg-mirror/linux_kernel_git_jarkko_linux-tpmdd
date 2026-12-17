// SPDX-License-Identifier: GPL-2.0
/*
 * Handling of TPM command and other buffers.
 */

#include "tpm.h"

static void __tpm_buf_size_invariant(struct tpm_buf *buf, u16 buf_size)
{
	u32 buf_size_2 = (u32)buf->capacity + offsetof(struct tpm_buf, data);

	if (!buf->capacity) {
		if (buf_size > TPM_BUFSIZE) {
			WARN(1, "%s: size overflow: %u\n", __func__, buf_size);
			buf->flags |= TPM_BUF_INVALID;
		}
	} else {
		if (buf_size != buf_size_2) {
			WARN(1, "%s: size mismatch: %u != %u\n", __func__,
			     buf_size, buf_size_2);
			buf->flags |= TPM_BUF_INVALID;
		}
	}
}

static void __tpm_buf_reset(struct tpm_buf *buf, u16 buf_size, u16 tag,
			    u32 ordinal)
{
	struct tpm_header *head = (struct tpm_header *)buf->data;

	__tpm_buf_size_invariant(buf, buf_size);

	if (buf->flags & TPM_BUF_INVALID)
		return;

	WARN_ON(tag != TPM_TAG_RQU_COMMAND && tag != TPM_TAG_RQU_AUTH1_COMMAND &&
		tag != TPM_TAG_RQU_AUTH2_COMMAND && tag != TPM2_ST_NO_SESSIONS &&
		tag != TPM2_ST_SESSIONS && tag != 0);

	buf->flags = 0;
	buf->length = sizeof(*head);
	buf->capacity = buf_size - offsetof(struct tpm_buf, data);
	buf->handles = 0;
	head->tag = cpu_to_be16(tag);
	head->length = cpu_to_be32(sizeof(*head));
	head->ordinal = cpu_to_be32(ordinal);
}

static void __tpm_buf_reset_sized(struct tpm_buf *buf, u16 buf_size)
{
	__tpm_buf_size_invariant(buf, buf_size);

	if (buf->flags & TPM_BUF_INVALID)
		return;

	buf->flags = TPM_BUF_TPM2B;
	buf->length = 2;
	buf->capacity = buf_size - offsetof(struct tpm_buf, data);
	buf->handles = 0;
	buf->data[0] = 0;
	buf->data[1] = 0;
}

/**
 * tpm_buf_init() - Initialize a TPM command
 * @buf:	A &tpm_buf
 * @buf_size:	Size of the buffer.
 * @tag:	TPM command tag
 * @ordinal:	A command ordinal
 */
void tpm_buf_init(struct tpm_buf *buf, u16 buf_size, u16 tag, u32 ordinal)
{
	memset(buf, 0, buf_size);
	__tpm_buf_reset(buf, buf_size, tag, ordinal);
}
EXPORT_SYMBOL_GPL(tpm_buf_init);

/**
 * tpm_buf_init_sized() - Initialize a sized buffer
 * @buf:	A &tpm_buf
 * @buf_size:	Size of the buffer.
 */
void tpm_buf_init_sized(struct tpm_buf *buf, u16 buf_size)
{
	memset(buf, 0, buf_size);
	__tpm_buf_reset_sized(buf, buf_size);
}

/**
 * tpm_buf_reset() - Re-initialize a TPM command
 * @buf:	A &tpm_buf
 * @tag:	TPM command tag
 * @ordinal:	A command ordinal
 */
void tpm_buf_reset(struct tpm_buf *buf, u16 tag, u32 ordinal)
{
	u16 buf_size = buf->capacity + offsetof(struct tpm_buf, data);

	__tpm_buf_reset(buf, buf_size, tag, ordinal);
}
EXPORT_SYMBOL_GPL(tpm_buf_reset);

/**
 * tpm_buf_length() - Return the number of bytes consumed by the data
 * @buf:	A &tpm_buf
 *
 * Return: The number of bytes consumed by the buffer
 */
u16 tpm_buf_length(struct tpm_buf *buf)
{
	return buf->length;
}
EXPORT_SYMBOL_GPL(tpm_buf_length);

/**
 * tpm_buf_reserve() - Reserve command space to fill before transmission
 * @buf:	An initialized TPM buffer
 * @len:	Number of bytes to reserve
 *
 * Return: The reserved space, or NULL if the buffer is invalid or too small.
 */
u8 *tpm_buf_reserve(struct tpm_buf *buf, size_t len)
{
	u8 *data;

	if (buf->flags & TPM_BUF_INVALID)
		return NULL;

	if (range_overflows_t(size_t, buf->length, len, buf->capacity)) {
		WARN(1, "tpm_buf: write overflow\n");
		buf->flags |= TPM_BUF_INVALID;
		return NULL;
	}

	data = &buf->data[buf->length];
	buf->length += len;

	if (buf->flags & TPM_BUF_TPM2B)
		((__be16 *)buf->data)[0] = cpu_to_be16(buf->length - 2);
	else
		((struct tpm_header *)buf->data)->length = cpu_to_be32(buf->length);

	return data;
}

/**
 * tpm_buf_append() - Append data to an initialized buffer
 * @buf:	A &tpm_buf
 * @new_data:	A data blob
 * @new_length:	Size of the appended data
 */
void tpm_buf_append(struct tpm_buf *buf, const u8 *new_data, u16 new_length)
{
	u8 *data;

	data = tpm_buf_reserve(buf, new_length);
	if (data)
		memcpy(data, new_data, new_length);
}
EXPORT_SYMBOL_GPL(tpm_buf_append);

void tpm_buf_append_u8(struct tpm_buf *buf, const u8 value)
{
	tpm_buf_append(buf, &value, 1);
}
EXPORT_SYMBOL_GPL(tpm_buf_append_u8);

void tpm_buf_append_u16(struct tpm_buf *buf, const u16 value)
{
	__be16 value2 = cpu_to_be16(value);

	tpm_buf_append(buf, (u8 *)&value2, 2);
}
EXPORT_SYMBOL_GPL(tpm_buf_append_u16);

void tpm_buf_append_u32(struct tpm_buf *buf, const u32 value)
{
	__be32 value2 = cpu_to_be32(value);

	tpm_buf_append(buf, (u8 *)&value2, 4);
}
EXPORT_SYMBOL_GPL(tpm_buf_append_u32);

/**
 * tpm_buf_append_handle() - Add a handle
 * @buf:	&tpm_buf instance
 * @handle:	a TPM object handle
 *
 * Add a handle to the buffer, and increase the count tracking the number of
 * handles in the command buffer. Works only for command buffers.
 */
void tpm_buf_append_handle(struct tpm_buf *buf, u32 handle)
{
	if (buf->flags & TPM_BUF_INVALID)
		return;

	if (buf->flags & TPM_BUF_TPM2B) {
		WARN(1, "tpm-buf: invalid type: TPM2B\n");
		buf->flags |= TPM_BUF_INVALID;
		return;
	}

	tpm_buf_append_u32(buf, handle);
	buf->handles++;
}

/**
 * tpm_buf_read_u16() - Read 16-bit word from a TPM buffer
 * @buf:	&tpm_buf instance
 * @offset:	offset within the buffer
 * @value:	returns the 16-bit word
 *
 * Return: true on success, and @offset is advanced, or false if the read
 * would cross the end of the buffer.
 */
bool __must_check tpm_buf_read_u16(const struct tpm_buf *buf, off_t *offset,
				   u16 *value)
{
	__be16 value_be;

	if (!tpm_buf_read(buf, offset, sizeof(value_be), &value_be))
		return false;

	*value = be16_to_cpu(value_be);
	return true;
}
EXPORT_SYMBOL_GPL(tpm_buf_read_u16);

/**
 * tpm_buf_read_u32() - Read 32-bit word from a TPM buffer
 * @buf:	&tpm_buf instance
 * @offset:	offset within the buffer
 * @value:	returns the 32-bit word
 *
 * Return: true on success, and @offset is advanced, or false if the read
 * would cross the end of the buffer.
 */
bool __must_check tpm_buf_read_u32(const struct tpm_buf *buf, off_t *offset,
				   u32 *value)
{
	__be32 value_be;

	if (!tpm_buf_read(buf, offset, sizeof(value_be), &value_be))
		return false;

	*value = be32_to_cpu(value_be);
	return true;
}
EXPORT_SYMBOL_GPL(tpm_buf_read_u32);


