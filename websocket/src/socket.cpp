#include <dmsdk/dlib/socket.h>
#include <dmsdk/dlib/sslsocket.h>
#include "websocket.h"

namespace dmWebsocket
{

dmSocket::Result WaitForSocket(WebsocketConnection* conn, dmSocket::SelectorKind kind, int timeout)
{
    dmSocket::Selector selector;
    dmSocket::SelectorZero(&selector);
    dmSocket::SelectorSet(&selector, kind, conn->m_Socket);
    return dmSocket::Select(&selector, timeout);
}

dmSocket::Result Send(WebsocketConnection* conn, const char* buffer, int length, int* out_sent_bytes)
{
    if (out_sent_bytes)
    {
        *out_sent_bytes = 0;
    }
    if (length == 0)
    {
        return dmSocket::RESULT_OK;
    }

    int sent_bytes = 0;
    dmSocket::Result r;

    if (conn->m_SSLSocket)
    {
        r = dmSSLSocket::Send(conn->m_SSLSocket, buffer, length, &sent_bytes);
    }
    else
    {
        r = dmSocket::Send(conn->m_Socket, buffer, length, &sent_bytes);
    }

    if (out_sent_bytes)
    {
        *out_sent_bytes = r == dmSocket::RESULT_OK ? sent_bytes : 0;
    }

    if (r == dmSocket::RESULT_OK && sent_bytes > 0)
    {
        DebugPrint(2, "Sent buffer:", buffer, sent_bytes);
    }

    if (r == dmSocket::RESULT_TRY_AGAIN || (r == dmSocket::RESULT_OK && sent_bytes == 0))
    {
        return dmSocket::RESULT_WOULDBLOCK;
    }

    return r;
}

dmSocket::Result Receive(WebsocketConnection* conn, void* buffer, int length, int* received_bytes)
{
    dmSocket::Result sr;
    if (conn->m_SSLSocket)
        sr = dmSSLSocket::Receive(conn->m_SSLSocket, buffer, length, received_bytes);
    else
        sr = dmSocket::Receive(conn->m_Socket, buffer, length, received_bytes);

    int num_bytes = received_bytes ? (uint32_t)*received_bytes : 0;
    if (sr == dmSocket::RESULT_OK && num_bytes > 0)
        DebugPrint(2, "Received bytes:", buffer, num_bytes);

    return sr;
}

} // namespace
