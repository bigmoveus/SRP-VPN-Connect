#include "structure.h"

#include "loggers/network_logger.h"

bool ptcEnsureNextInit(tunnel_t *t, line_t *l, ptc_lstate_t *ls)
{
    ptc_tstate_t *state = tunnelGetState(t);
    if (state->source_epoch != NULL &&
        UNLIKELY(ls->source_epoch == 0 ||
                 state->source_epoch(state->source_epoch_context, &lineGetSourceAddressContext(l)->ip_address) !=
                     ls->source_epoch))
    {
        ptcCloseLineForStop(t, l);
        return false;
    }
    if (ls->next_init_sent)
    {
        return true;
    }

    ls->next_init_sent = true;
    return lineCallWithRef(l, tunnelNextUpStreamInit, t);
}

void ptcOpenLineTask(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }

    ptc_lstate_t *ls = lineGetState(l, t);

    if (! ptcEnsureNextInit(t, l, ls))
    {
        ptcNextGateLeave(t);
        return;
    }

    ls = lineGetState(l, t);
    if (ls->kind == kPtcLineKindUdp && ! ptcArmUdpIdleOnOwnerThread(ls))
    {
        ptcCloseLineFromNetwork(t, l);
    }
    ptcNextGateLeave(t);
}

/* Bound retained allocation as well as payload. A short or empty datagram can
 * still own a whole pool buffer. Refusal leaves the caller owning its buffer. */
static bool ptcQueueInitialUdp(ptc_lstate_t *ls, sbuf_t *buf)
{
    enum
    {
        kMaxDatagrams = 64,
        kMaxBytes     = 64 * 1024,
        kMaxCharge    = 1024 * 1024
    };
    buffer_queue_t *queue = &ls->udp_startup;
    const size_t    bytes = sbufGetLength(buf);
    size_t          charge;
    if (bufferqueueGetEntryCount(queue) >= kMaxDatagrams || bytes > kMaxBytes ||
        bufferqueueGetLength(queue) > kMaxBytes - bytes || ! sbufTryGetQueueCharge(buf, &charge) ||
        charge > kMaxCharge || bufferqueueGetCharge(queue) > kMaxCharge - charge ||
        ! bufferqueueTryPushBack(queue, &buf))
    {
        LOGD("PacketsToConnection: UDP startup queue is full; dropping a datagram");
        return false;
    }
    return true;
}

static void ptcFlushInitialUdp(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    ptc_lstate_t *ls = lineGetState(l, t);
    while (! ls->read_paused && bufferqueueGetEntryCount(&ls->udp_startup) != 0)
    {
        if (! ptcEnsureNextInit(t, l, ls))
        {
            ptcNextGateLeave(t);
            return;
        }
        sbuf_t *buf       = bufferqueuePopFront(&ls->udp_startup);
        ls->udp_delivered = true;
        if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf))
        {
            ptcNextGateLeave(t);
            return;
        }
    }
    ls->udp_flush_pending = false;
    ptcNextGateLeave(t);
}

void ptcResumeInitialUdp(tunnel_t *t, line_t *l, ptc_lstate_t *ls)
{
    if (ls->udp_flush_pending || bufferqueueGetEntryCount(&ls->udp_startup) == 0)
        return;

    /* Post one flush. Ingress already ahead of it in the worker queue must join
     * the same FIFO. Keep the flag through callbacks that can pause/resume. */
    ls->udp_flush_pending = true;
    if (lineScheduleTask(l, ptcFlushInitialUdp, t, NULL) != kLineTaskSubmitAcceptedAsync)
    {
        ls->udp_flush_pending = false;
        bufferqueueDestroy(&ls->udp_startup);
    }
}

void ptcDeliverPayloadTask(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    buffer_pool_t *pool = lineGetBufferPool(l);

    if (! ptcNextGateEnter(t))
    {
        bufferpoolReuseBuffer(pool, buf);
        ptcCloseLineForStop(t, l);
        return;
    }

    ptc_lstate_t *ls       = lineGetState(l, t);
    uint32_t      tcp_read = sbufGetLength(buf);

    if (! ptcEnsureNextInit(t, l, ls))
    {
        bufferpoolReuseBuffer(pool, buf);
        ptcNextGateLeave(t);
        return;
    }

    ls = lineGetState(l, t);

    if (ls->kind == kPtcLineKindUdp)
    {
        LOGD("PacketsToConnection: UDP delivery length=%u paused=%u",
             (unsigned int) tcp_read,
             ls->read_paused ? 1U : 0U);
        if (! ptcArmUdpIdleOnOwnerThread(ls))
        {
            bufferpoolReuseBuffer(pool, buf);
            ptcCloseLineFromNetwork(t, l);
            ptcNextGateLeave(t);
            return;
        }
        if (ls->read_paused || ls->udp_flush_pending)
        {
            if ((ls->read_paused && ls->udp_delivered) || ! ptcQueueInitialUdp(ls, buf))
                lineReuseBuffer(l, buf);
            ptcNextGateLeave(t);
            return;
        }
        ls->udp_delivered = true;
    }

    if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf))
    {
        ptcNextGateLeave(t);
        return;
    }

    ls = lineGetState(l, t);

    if (ls->kind == kPtcLineKindTcp)
    {
        if (ls->read_paused)
        {
            ww_lwip_engine_t *previous;
            const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
            assert(entered);
            discard    entered;
            const bool accumulated = ptcPausedReadAccumulateLocked(ls, tcp_read);
            wwLwipEngineLeave(ls->engine, previous);
            ptcNextGateLeave(t);
            discard accumulated;
            return;
        }

        ww_lwip_engine_t *previous;
        const bool        entered = wwLwipEngineEnter(ls->engine, &previous);
        assert(entered);
        discard entered;
        discard ptcReturnReceiveCreditLocked(ls, tcp_read);
        wwLwipEngineLeave(ls->engine, previous);
    }
    ptcNextGateLeave(t);
}

void ptcCloseLineTask(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    ptcCloseLineFromNetwork(t, l);
    ptcNextGateLeave(t);
}

void ptcResumeUpstreamTask(tunnel_t *t, line_t *l)
{
    if (! ptcNextGateEnter(t))
    {
        ptcCloseLineForStop(t, l);
        return;
    }
    const ptc_lstate_t *ls = lineGetState(l, t);
    if (! ls->write_paused)
        discard lineCallWithRef(l, tunnelNextUpStreamResume, t);
    ptcNextGateLeave(t);
}
