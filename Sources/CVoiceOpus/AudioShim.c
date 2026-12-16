/*
 * AudioShim.c — libopus 1.6.1 fixed-point wrapper.
 * Standard API and ctl only. Variadic ctl calls are confined to this file.
 */
#include "AudioShim.h"

#include <stdlib.h>
#include <opus.h>

struct cvo_enc { OpusEncoder *e; };
struct cvo_dec { OpusDecoder *d; };

static int32_t cvo_opus_err(int err)
{
    return CVO_ERR_OPUS_BASE + (int32_t)err;
}

static int32_t cvo_enc_tune(OpusEncoder *e, int32_t bitrate)
{
    int r;

    r = opus_encoder_ctl(e, OPUS_SET_BITRATE(bitrate));
    if (r != OPUS_OK) return cvo_opus_err(r);
    r = opus_encoder_ctl(e, OPUS_SET_VBR(0));                 /* 0 = CBR */
    if (r != OPUS_OK) return cvo_opus_err(r);
    r = opus_encoder_ctl(e, OPUS_SET_COMPLEXITY(5));
    if (r != OPUS_OK) return cvo_opus_err(r);
    r = opus_encoder_ctl(e, OPUS_SET_INBAND_FEC(1));
    if (r != OPUS_OK) return cvo_opus_err(r);
    r = opus_encoder_ctl(e, OPUS_SET_PACKET_LOSS_PERC(10));
    if (r != OPUS_OK) return cvo_opus_err(r);
    r = opus_encoder_ctl(e, OPUS_SET_DTX(0));
    if (r != OPUS_OK) return cvo_opus_err(r);
    return CVO_OK;
}

int32_t cvo_enc_create(int32_t bitrate, cvo_enc_t *out)
{
    int err = OPUS_OK;
    OpusEncoder *e;
    struct cvo_enc *h;
    int32_t rc;

    if (out == NULL) return CVO_ERR_ARG;
    *out = NULL;
    if (bitrate < CVO_BITRATE_MIN || bitrate > CVO_BITRATE_MAX) return CVO_ERR_ARG;

    h = (struct cvo_enc *)calloc(1, sizeof *h);
    if (h == NULL) return CVO_ERR_ALLOC;

    e = opus_encoder_create(CVO_RATE, CVO_CHANNELS, OPUS_APPLICATION_VOIP, &err);
    if (e == NULL || err != OPUS_OK) {
        free(h);
        return cvo_opus_err(err != OPUS_OK ? err : OPUS_INTERNAL_ERROR);
    }
    rc = cvo_enc_tune(e, bitrate);
    if (rc != CVO_OK) {
        opus_encoder_destroy(e);
        free(h);
        return rc;
    }
    h->e = e;
    *out = h;
    return CVO_OK;
}

void cvo_enc_destroy(cvo_enc_t enc)
{
    if (enc == NULL) return;
    if (enc->e != NULL) opus_encoder_destroy(enc->e);
    free(enc);
}

int32_t cvo_enc_lookahead(cvo_enc_t enc)
{
    opus_int32 la = 0;
    int r;

    if (enc == NULL || enc->e == NULL) return CVO_ERR_ARG;
    r = opus_encoder_ctl(enc->e, OPUS_GET_LOOKAHEAD(&la));
    if (r != OPUS_OK) return cvo_opus_err(r);
    return (int32_t)la;
}

int32_t cvo_enc_encode(cvo_enc_t enc, const int16_t *pcm, int32_t samples,
                       uint8_t *out, int32_t out_cap)
{
    int r;

    if (enc == NULL || enc->e == NULL || pcm == NULL || out == NULL) return CVO_ERR_ARG;
    if (samples != CVO_FRAME_SAMPLES) return CVO_ERR_ARG;
    if (out_cap < CVO_MAX_DATA_BYTES) return CVO_ERR_ARG;

    r = opus_encode(enc->e, pcm, samples, out, CVO_MAX_DATA_BYTES);
    if (r < 0) return cvo_opus_err(r);
    if (r == 0 || r > CVO_MAX_DATA_BYTES) return cvo_opus_err(OPUS_INTERNAL_ERROR);
    return (int32_t)r;
}

int32_t cvo_dec_create(cvo_dec_t *out)
{
    int err = OPUS_OK;
    OpusDecoder *d;
    struct cvo_dec *h;

    if (out == NULL) return CVO_ERR_ARG;
    *out = NULL;

    h = (struct cvo_dec *)calloc(1, sizeof *h);
    if (h == NULL) return CVO_ERR_ALLOC;

    d = opus_decoder_create(CVO_RATE, CVO_CHANNELS, &err);
    if (d == NULL || err != OPUS_OK) {
        free(h);
        return cvo_opus_err(err != OPUS_OK ? err : OPUS_INTERNAL_ERROR);
    }
    h->d = d;
    *out = h;
    return CVO_OK;
}

void cvo_dec_destroy(cvo_dec_t dec)
{
    if (dec == NULL) return;
    if (dec->d != NULL) opus_decoder_destroy(dec->d);
    free(dec);
}

int32_t cvo_dec_reset(cvo_dec_t dec)
{
    int r;

    if (dec == NULL || dec->d == NULL) return CVO_ERR_ARG;
    r = opus_decoder_ctl(dec->d, OPUS_RESET_STATE);
    return (r == OPUS_OK) ? CVO_OK : cvo_opus_err(r);
}

int32_t cvo_dec_decode(cvo_dec_t dec, const uint8_t *data, int32_t len,
                       int16_t *pcm, int32_t samples, int32_t fec)
{
    int r;

    if (dec == NULL || dec->d == NULL || pcm == NULL) return CVO_ERR_ARG;
    if (samples <= 0 || samples > CVO_MAX_PLC_SAMPLES) return CVO_ERR_ARG;
    if (fec != 0 && fec != 1) return CVO_ERR_ARG;
    if (data == NULL) {
        if (len != 0 || fec != 0) return CVO_ERR_ARG;     /* PLC only */
    } else {
        if (len < 1 || len > CVO_MAX_PACKET_BYTES) return CVO_ERR_ARG;
    }

    r = opus_decode(dec->d, data, len, pcm, samples, fec);
    if (r < 0) return cvo_opus_err(r);
    return (int32_t)r;
}

int32_t cvo_packet_samples(const uint8_t *data, int32_t len)
{
    int r;

    if (data == NULL || len < 1 || len > CVO_MAX_PACKET_BYTES) return CVO_ERR_ARG;
    r = opus_packet_get_nb_samples(data, len, CVO_RATE);
    if (r < 0) return cvo_opus_err(r);
    return (int32_t)r;
}
