#ifndef REFERENCE_H
#define REFERENCE_H

typedef unsigned long size_t;

/* Reference ABI: the input length is a count of elements. */
int read(const unsigned char *in, size_t in_count,
         unsigned char *out, size_t out_count);

#endif
