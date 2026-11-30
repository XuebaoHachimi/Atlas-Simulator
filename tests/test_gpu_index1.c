/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <glib.h>
#include <stdint.h>
#include <string.h>

#define qemu_log_mask(...) ((void)0)

static uint16_t lduw_le_p(const void *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return GUINT16_FROM_LE(v);
}

static uint32_t ldl_le_p(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return GUINT32_FROM_LE(v);
}

static void stw_le_p(void *p, uint16_t v)
{
    v = GUINT16_TO_LE(v);
    memcpy(p, &v, sizeof(v));
}

static void stl_le_p(void *p, uint32_t v)
{
    v = GUINT32_TO_LE(v);
    memcpy(p, &v, sizeof(v));
}

#include "../engine/qemu-overlay/hw/arm/best1503-gpu.h"

#define TARGET_ADDR 0x20000000u
#define SOURCE_ADDR 0x20001000u
#define BACKGROUND  0xffabcdefu
#define CLUT_0      0xff102030u
#define CLUT_1      0xff90a0b0u
#define BLIT_MODE   0x10001181u
#define PATH_MODE   0x10001102u
#define POINT       0x01000300u
#define LINEAR      0x01010300u
#define BILINEAR    0x01020300u

static uint8_t source[64], target[4096];
static unsigned source_reads;

static bool read_ram(uint32_t address, void *out, unsigned size)
{
    if (address == SOURCE_ADDR && size <= sizeof(source)) {
        source_reads++;
        memcpy(out, source, size);
        return true;
    }
    if (address == TARGET_ADDR && size <= sizeof(target)) {
        memcpy(out, target, size);
        return true;
    }
    return false;
}

static uint32_t float_bits(float value)
{
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return bits;
}

static BesGpuWork *draw(uint32_t mode, uint32_t format, unsigned sw,
                        unsigned stride, unsigned width, unsigned height,
                        float x, float y, const char **error)
{
    uint32_t regs[BES_GPU_REGS] = {0};
    uint8_t command[48] = {0};
    unsigned bytes = 16;

    source_reads = 0;
    for (unsigned i = 0; i < (width + 1) * height; i++) {
        stl_le_p(target + 4 * i, BACKGROUND);
    }
    regs[0xa00] = mode;
    regs[0xa02] = 0xffffffff;
    regs[0xa10] = 0x103;
    regs[0xa11] = TARGET_ADDR;
    regs[0xa12] = 4 * (width + 1);
    regs[0xa13] = (width + 1) | (height << 16);
    regs[0xa25] = format;
    regs[0xa29] = SOURCE_ADDR;
    regs[0xa2b] = stride;
    regs[0xa2f] = sw | (2 << 16);
    regs[0xb00] = CLUT_0;
    regs[0xb01] = CLUT_1;
    /* Pixel-center offsets match the command encoding for each filter. */
    regs[0xa18] = float_bits((x + (format == POINT ? 0.5f : 0)) / sw);
    regs[0xa19] = float_bits((y + (format == BILINEAR ? 0 : 0.5f)) / 2);
    regs[0xa1a] = float_bits(1);
    regs[0xa1c] = float_bits(1.0f / sw);
    regs[0xa1f] = 1;
    regs[0xa21] = float_bits(0.5f);

    if (mode == PATH_MODE) {
        const uint16_t path[] = {
            2, 0, 0, 4, width, 0, 4, width, height, 4, 0, height, 1, 0, 0, 0,
        };
        regs[0xa34] = 0x03100000;
        regs[0xa3a] = regs[0xa13];
        regs[0xa40] = regs[0xa44] = float_bits(1);
        stl_le_p(command, 0x40000000 | (sizeof(path) / 8));
        for (unsigned i = 0; i < G_N_ELEMENTS(path); i++) {
            stw_le_p(command + 8 + 2 * i, path[i]);
        }
        bytes = 8 + sizeof(path);
    } else {
        stl_le_p(command, 0x40000001);
        stl_le_p(command + 12, width | (height << 16));
    }
    stl_le_p(command + bytes, 5);
    return gpu_sw_prepare(regs, command, bytes + 8, read_ram, error);
}

static void check_pixel(const BesGpuTarget *t, unsigned x, unsigned y,
                        uint32_t expected)
{
    uint32_t actual = ldl_le_p(t->pixels + y * t->stride + 4 * x);
    if (actual != expected) {
        g_error("pixel (%u, %u): expected %08x, got %08x", x, y, expected, actual);
    }
}

static void check_rows(uint32_t mode, uint32_t format, unsigned width,
                       unsigned stride, const char *row0, const char *row1)
{
    const char *error = NULL;
    BesGpuWork *work = draw(mode, format, width, stride, width, 2, 0, 0, &error);
    if (!work) {
        g_error("mode %08x, format %08x, %u pixels/stride %u: %s",
                mode, format, width, stride, error);
    }
    g_assert_cmpuint(work->target_count, ==, 1);
    g_assert_cmpuint(source_reads, ==, 1);
    for (unsigned x = 0; x < width; x++) {
        check_pixel(&work->targets[0], x, 0, row0[x] == '1' ? CLUT_1 : CLUT_0);
        check_pixel(&work->targets[0], x, 1, row1[x] == '1' ? CLUT_1 : CLUT_0);
    }
    check_pixel(&work->targets[0], width, 0, BACKGROUND);
    check_pixel(&work->targets[0], width, 1, BACKGROUND);
    gpu_sw_free(work);
}

static void check_device_stride(unsigned width, unsigned stride)
{
    char row0[224], row1[224];
    memset(row0, '0', width);
    memset(row1, '0', width);
    row0[0] = row0[width - 8] = row1[7] = row1[width - 1] = '1';

    memset(source, 0, sizeof(source));
    memset(source + width / 8, 0xff, stride - width / 8);
    source[0] = source[width / 8 - 1] = 0x80;
    source[stride] = source[stride + width / 8 - 1] = 0x01;
    check_rows(BLIT_MODE, POINT, width, stride, row0, row1);
    check_rows(PATH_MODE, POINT, width, stride, row0, row1);
}

static void check_filters(uint32_t mode)
{
    /* At (7.5, 0.25) the top-right tap is 1. POINT picks that tap;
     * LINEAR gives it weight 1/2 and BI_LINEAR gives it weight 3/8. */
    const uint32_t formats[] = {POINT, LINEAR, BILINEAR};
    const uint32_t expected[] = {CLUT_1, 0xff506070, 0xff405060};
    memset(source, 0, sizeof(source));
    source[1] = 0x80;
    for (unsigned i = 0; i < G_N_ELEMENTS(formats); i++) {
        const char *error = NULL;
        BesGpuWork *work = draw(mode, formats[i], 16, 2, 1, 1, 7.5f, 0.25f, &error);
        if (!work) {
            g_error("filter %08x: %s", formats[i], error);
        }
        check_pixel(&work->targets[0], 0, 0, expected[i]);
        gpu_sw_free(work);
    }
}

int main(void)
{
    const uint32_t modes[] = {BLIT_MODE, PATH_MODE};
    const uint32_t formats[] = {POINT, LINEAR, BILINEAR};
    for (unsigned m = 0; m < G_N_ELEMENTS(modes); m++) {
        for (unsigned f = 0; f < G_N_ELEMENTS(formats); f++) {
            for (unsigned stride = 2; stride <= 3; stride++) {
                /* Both AP QR writers use shift 7 - (x & 7): n67
                 * 3.1.175 at 0x1c9b50-0x1c9b6e, n66 3.1.32 at
                 * 0x17f034-0x17f064. 0x92 therefore starts with 10010010.
                 * Unused low bits and any extra stride byte are all ones. */
                memset(source, 0xff, sizeof(source));
                source[0] = 0x92;
                source[1] = 0x7f;
                source[stride] = 0x61;
                source[stride + 1] = 0xbf;
                check_rows(modes[m], formats[f], 10, stride, "1001001001", "0110000110");
            }
            const char *error = NULL;
            BesGpuWork *work = draw(modes[m], formats[f], 10, 1, 10, 2, 0, 0, &error);
            g_assert_null(work);
            g_assert_cmpstr(error, ==, "unsupported or unsafe image source");
            g_assert_cmpuint(source_reads, ==, 0);
        }
        check_filters(modes[m]);
    }
    check_device_stride(224, 32); /* n67 QR command layout */
    check_device_stride(128, 16); /* n66 QR command layout */
    g_print("GPU 1-bit indexed source passed\n");
    return 0;
}
