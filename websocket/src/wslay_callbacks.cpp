#include "websocket.h"

#if defined(HAVE_WSLAY)

namespace dmWebsocket
{

const struct wslay_event_callbacks g_WslCallbacks = {
    WSL_RecvCallback,
    WSL_SendCallback,
    WSL_GenmaskCallback,
    NULL,
    NULL,
    NULL,
    WSL_OnMsgRecvCallback
};

#define WSLAY_CASE(_X) case _X: return #_X;

const char* WSL_ResultToString(int err)
{
    switch(err) {
        WSLAY_CASE(WSLAY_ERR_WANT_READ);
        WSLAY_CASE(WSLAY_ERR_WANT_WRITE);
        WSLAY_CASE(WSLAY_ERR_PROTO);
        WSLAY_CASE(WSLAY_ERR_INVALID_ARGUMENT);
        WSLAY_CASE(WSLAY_ERR_INVALID_CALLBACK);
        WSLAY_CASE(WSLAY_ERR_NO_MORE_MSG);
        WSLAY_CASE(WSLAY_ERR_CALLBACK_FAILURE);
        WSLAY_CASE(WSLAY_ERR_WOULDBLOCK);
        WSLAY_CASE(WSLAY_ERR_NOMEM);
        default: return "Unknown error";
    };
}

#undef WSLAY_CASE


int WSL_Init(wslay_event_context_ptr* ctx, ssize_t buffer_size, void* userctx)
{
    // Currently only supports client implementation
    return wslay_event_context_client_init(ctx, &g_WslCallbacks, userctx);
}


void WSL_Exit(wslay_event_context_ptr ctx)
{
    wslay_event_context_free(ctx);
}

int WSL_Close(wslay_event_context_ptr ctx)
{
    const char* reason = "";
    wslay_event_queue_close(ctx, WSLAY_CODE_NORMAL_CLOSURE, (const uint8_t*)reason, 0);
    return 0;
}

int WSL_Poll(WebsocketConnection* conn)
{
    DM_MUTEX_SCOPED_LOCK(conn->m_Mutex);
    // A readable peer or a large send queue must yield to updates and disconnects.
    conn->m_ReceiveCallsLeft = 32;
    conn->m_SendCallsLeft = 32;
    int r = 0;
    if ((r = wslay_event_recv(conn->m_Ctx)) != 0 || (r = wslay_event_send(conn->m_Ctx)) != 0) {
        dmLogInfo("Websocket poll error: %s", WSL_ResultToString(r)); // expected during intentional disconnect
    }
    return r;
}

ssize_t WSL_RecvCallback(wslay_event_context_ptr ctx, uint8_t *buf, size_t len, int flags, void *user_data)
{
    WebsocketConnection* conn = (WebsocketConnection*)user_data;
    DM_MUTEX_SCOPED_LOCK(conn->m_Mutex);
    // Let the main thread consume its batch before pulling more data. Automatic
    // PONGs are coalesced inside WSlay; outgoing frames must not block receives.
    // WSlay may still finish parsing its buffered frames before yielding.
    if (conn->m_ReceiveCallsLeft == 0 || conn->m_Messages.Size() >= 256)
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }
    --conn->m_ReceiveCallsLeft;

    int r = -1; // received bytes if >=0, error if < 0

    if (conn->m_HasHandshakeData)
    {
        r = conn->m_BufferSize;
        memcpy(buf, conn->m_Buffer, r);
        conn->m_BufferSize = 0;
        conn->m_HasHandshakeData = 0;
        return r;
    }

    dmSocket::Result socket_result = Receive(conn, buf, len, &r);

    if (dmSocket::RESULT_OK == socket_result && r == 0)
        socket_result = dmSocket::RESULT_CONNABORTED;

    if (dmSocket::RESULT_OK != socket_result)
    {
        if (socket_result == dmSocket::RESULT_WOULDBLOCK || socket_result == dmSocket::RESULT_TRY_AGAIN) {
            wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        }
        else
            wslay_event_set_error(ctx, WSLAY_ERR_CALLBACK_FAILURE);
        return -1;
    }
    return r;
}

ssize_t WSL_SendCallback(wslay_event_context_ptr ctx, const uint8_t *data, size_t len, int flags, void *user_data)
{
    WebsocketConnection* conn = (WebsocketConnection*)user_data;
    DM_MUTEX_SCOPED_LOCK(conn->m_Mutex);
    if (conn->m_SendCallsLeft == 0)
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }
    --conn->m_SendCallsLeft;

    int sent_bytes = 0;
    int length = len < 64 * 1024 ? len : 64 * 1024;
    dmSocket::Result socket_result = Send(conn, (const char*)data, length, &sent_bytes);

    if (socket_result != dmSocket::RESULT_OK)
    {
        if (socket_result == dmSocket::RESULT_WOULDBLOCK || socket_result == dmSocket::RESULT_TRY_AGAIN)
            wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        else
            wslay_event_set_error(ctx, WSLAY_ERR_CALLBACK_FAILURE);
        return -1;
    }
    return (ssize_t)sent_bytes;
}

// Might be called multiple times for a connection receiving multiple events
void WSL_OnMsgRecvCallback(wslay_event_context_ptr ctx, const struct wslay_event_on_msg_recv_arg *arg, void *user_data)
{
    WebsocketConnection* conn = (WebsocketConnection*)user_data;
    DM_MUTEX_SCOPED_LOCK(conn->m_Mutex);

    if (arg->opcode == WSLAY_TEXT_FRAME || arg->opcode == WSLAY_BINARY_FRAME)
    {
        PushMessage(conn, MESSAGE_TYPE_NORMAL, arg->msg_length, arg->msg, 0);
    }
    else if (arg->opcode == WSLAY_CONNECTION_CLOSE)
    {
        // The first two bytes is the close code
        const uint8_t* reason = (const uint8_t*)"";
        size_t len = arg->msg_length;
        if (arg->msg_length > 2)
        {
            reason = arg->msg + 2;
            len -= 2;
        }

        char buffer[1024];
        uint16_t status_code = wslay_event_get_status_code_received(ctx);
        len = dmSnPrintf(buffer, sizeof(buffer), "Server closing (%u). Reason: '%s'", status_code, reason);
        PushMessage(conn, MESSAGE_TYPE_CLOSE, len, (const uint8_t*)buffer, status_code);

        if (!wslay_event_get_close_sent(ctx))
        {
            wslay_event_queue_close(ctx, arg->status_code, (const uint8_t*)buffer, len);
        }

        DebugLog(dmWebsocket::DEBUG_STATE_CHANGES, "%s", buffer);
    }
}

// ************************************************************************************************


int WSL_GenmaskCallback(wslay_event_context_ptr ctx, uint8_t *buf, size_t len, void *user_data) {
    pcg32_random_t rnd;
    pcg32_srandom_r(&rnd, dmTime::GetTime(), 31452);
    for (unsigned int i = 0; i < len; i++) {
        buf[i] = (uint8_t)(pcg32_random_r(&rnd) & 0xFF);
    }
    return 0;
}

} // namespace

#endif // HAVE_WSLAY
