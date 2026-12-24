// Include the implementation to exercise the internal lifecycle without starting an engine.
#include "../websocket/src/websocket.cpp"

#include <dmsdk/dlib/atomic.h>

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); abort(); } } while (0)

using namespace dmWebsocket;

static WebsocketConnection* NewConnection()
{
    WebsocketConnection* conn = CreateConnection("ws://127.0.0.1:1/");
    if (g_Websocket.m_Connections.Full())
    {
        g_Websocket.m_Connections.OffsetCapacity(4);
    }

    g_Websocket.m_Connections.Push(conn);
    return conn;
}

// Updating before the worker starts must retain the connection instead of freeing it.
static void TestUpdateBeforeWorkerStarts()
{
    WebsocketConnection* conn = NewConnection();
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Size() == 1);
    CHECK(g_Websocket.m_Connections[0] == conn);

    CloseConnection(conn);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

struct DelayedWorker
{
    WebsocketConnection* m_Connection;
    int32_atomic_t       m_Started;
    int32_atomic_t       m_Released;

    DelayedWorker(WebsocketConnection* conn)
    : m_Connection(conn), m_Started(0), m_Released(0)
    {
    }

};

static void RunDelayedWorker(void* data)
{
    DelayedWorker* worker = (DelayedWorker*)data;
    dmAtomicIncrement32(&worker->m_Started);
    while (!dmAtomicGet32(&worker->m_Released))
    {
        dmTime::Sleep(0);
    }

    ConnectionWorker(worker->m_Connection);
    DM_MUTEX_SCOPED_LOCK(worker->m_Connection->m_Mutex);
    CHECK(worker->m_Connection->m_State == STATE_DISCONNECTED);
    CHECK(worker->m_Connection->m_Connection == 0);
}

// A canceled worker must exit without dialing or reviving the connection; deletion must join it.
static void TestDisconnectBeforeWorkerStarts()
{
    WebsocketConnection* conn = NewConnection();
    DelayedWorker worker(conn);
    conn->m_ConnectionThread = dmThread::New(RunDelayedWorker, 0x80000, &worker, "WSTestDelayed");
    while (!dmAtomicGet32(&worker.m_Started))
    {
        dmTime::Sleep(0);
    }

    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Size() == 1);
    CloseConnection(conn);
    dmAtomicIncrement32(&worker.m_Released);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

struct StateWorker
{
    WebsocketConnection* m_Connection;
    int32_atomic_t       m_Started;
    int32_atomic_t       m_Stop;
    uint32_t             m_Transitions;

    StateWorker(WebsocketConnection* conn)
    : m_Connection(conn), m_Started(0), m_Stop(0), m_Transitions(0)
    {
    }

};

static void RunStateWorker(void* data)
{
    StateWorker* worker = (StateWorker*)data;
    dmAtomicIncrement32(&worker->m_Started);
    do
    {
        SetState(worker->m_Connection, STATE_HANDSHAKE_WRITE);
        SetState(worker->m_Connection, STATE_HANDSHAKE_READ);
        SetState(worker->m_Connection, STATE_CONNECTED);
        ++worker->m_Transitions;
    }
    while (!dmAtomicGet32(&worker->m_Stop));
}

// Worker transitions and main-thread observations must stay synchronized (also run under TSan).
static void TestConcurrentStateUpdates()
{
    WebsocketConnection* conn = NewConnection();
    StateWorker worker(conn);
    conn->m_ConnectionThread = dmThread::New(RunStateWorker, 0x80000, &worker, "WSTestState");
    while (!dmAtomicGet32(&worker.m_Started))
    {
        dmTime::Sleep(0);
    }

    // The worker cannot finish before these observations. Do not acquire a worker
    // completion signal before observing state: that would hide a missing lock from TSan.
    for (uint32_t i = 0; i < 1000; ++i)
    {
        OnUpdate(0);
    }

    dmAtomicIncrement32(&worker.m_Stop);
    dmThread::Join(conn->m_ConnectionThread);
    conn->m_ConnectionThread = 0;
    CHECK(worker.m_Transitions > 0);

    SetState(conn, STATE_DISCONNECTED);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

// EraseSwap must process every disconnected entry without accessing freed connections.
static void TestRemoveDisconnectedConnections()
{
    WebsocketConnection* first = NewConnection();
    WebsocketConnection* active = NewConnection();
    WebsocketConnection* last = NewConnection();
    CloseConnection(first);
    CloseConnection(last);

    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Size() == 1);
    CHECK(g_Websocket.m_Connections[0] == active);
    CloseConnection(active);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

// Exhausting a poll budget must yield without disabling WSlay or dropping queued data.
static void TestPollBudgetYields()
{
    WebsocketConnection* conn = NewConnection();
    CHECK(WSL_Init(&conn->m_Ctx, g_Websocket.m_BufferSize, conn) == 0);
    conn->m_ReceiveCallsLeft = 0;
    conn->m_SendCallsLeft = 0;
    CHECK(wslay_event_recv(conn->m_Ctx) == 0);
    CHECK(wslay_event_want_read(conn->m_Ctx));
    conn->m_ReceiveCallsLeft = 32;
    conn->m_Messages.SetCapacity(256);
    conn->m_Messages.SetSize(256);
    CHECK(wslay_event_recv(conn->m_Ctx) == 0);
    CHECK(wslay_event_want_read(conn->m_Ctx));

    wslay_event_msg msg;
    msg.opcode = WSLAY_BINARY_FRAME;
    msg.msg = (const uint8_t*)"queued";
    msg.msg_length = 6;
    CHECK(wslay_event_queue_msg(conn->m_Ctx, &msg) == 0);
    CHECK(wslay_event_send(conn->m_Ctx) == 0);
    CHECK(wslay_event_want_write(conn->m_Ctx));
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 1);

    CloseConnection(conn);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

struct PingPeer
{
    WebsocketConnection* m_Connection;
    uint32_t             m_ReadsLeft;
    uint32_t             m_WritesLeft;
    uint32_t             m_PingsReceived;
    uint32_t             m_PongsSent;

    PingPeer(WebsocketConnection* conn)
    : m_Connection(conn), m_ReadsLeft(0), m_WritesLeft(0), m_PingsReceived(0), m_PongsSent(0)
    {
    }

};

static ssize_t ReceivePingBurst(wslay_event_context_ptr ctx, uint8_t* buffer, size_t length, int flags, void* data)
{
    PingPeer* peer = (PingPeer*)data;
    if (peer->m_ReadsLeft == 0)
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }

    // Use the production receive callback, with buffered input instead of a socket.
    WebsocketConnection* conn = peer->m_Connection;
    uint32_t size = length < 4096 ? length : 4096;
    size -= size % 2;
    for (uint32_t i = 0; i < size; i += 2)
    {
        conn->m_Buffer[i] = (char)0x89; // Unmasked empty PING.
        conn->m_Buffer[i + 1] = 0;
    }

    conn->m_BufferSize = size;
    conn->m_HasHandshakeData = 1;
    ssize_t received = WSL_RecvCallback(ctx, buffer, length, flags, conn);
    if (received > 0)
    {
        --peer->m_ReadsLeft;
        peer->m_PingsReceived += received / 2;
    }

    return received;
}

static ssize_t SendPongBurst(wslay_event_context_ptr ctx, const uint8_t* buffer, size_t length, int flags, void* data)
{
    PingPeer* peer = (PingPeer*)data;
    if (peer->m_WritesLeft == 0)
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }

    CHECK(length == 6 && buffer[0] == 0x8a && buffer[1] == 0x80);
    --peer->m_WritesLeft;
    ++peer->m_PongsSent;
    return length;
}

static int GeneratePingMask(wslay_event_context_ptr ctx, uint8_t* buffer, size_t length, void* data)
{
    memset(buffer, 0, length);
    return 0;
}

// Repeated PINGs retain at most an in-flight PONG and the latest queued reply.
static void TestPingReplyCoalescing()
{
    WebsocketConnection* conn = NewConnection();
    PingPeer peer(conn);
    wslay_event_callbacks callbacks = { ReceivePingBurst, SendPongBurst, GeneratePingMask, 0, 0, 0, 0 };
    CHECK(wslay_event_context_client_init(&conn->m_Ctx, &callbacks, &peer) == 0);

    for (uint32_t i = 0; i < 16; ++i)
    {
        peer.m_ReadsLeft = 32;
        peer.m_WritesLeft = i < 8 ? 0 : 32;
        CHECK(WSL_Poll(conn) == 0);
        CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) <= 2);
        CHECK(wslay_event_want_read(conn->m_Ctx));
    }

    peer.m_ReadsLeft = 0;
    for (uint32_t i = 0; i < 128 && wslay_event_get_queued_msg_count(conn->m_Ctx); ++i)
    {
        peer.m_WritesLeft = 32;
        CHECK(WSL_Poll(conn) == 0);
    }

    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 0);
    CHECK(peer.m_PongsSent > 0 && peer.m_PongsSent < peer.m_PingsReceived);
    CHECK(conn->m_Messages.Empty());
    CloseConnection(conn);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

// Queued application sends must not block receives needed for full-duplex progress.
static void TestApplicationBacklogAllowsReceive()
{
    WebsocketConnection* conn = NewConnection();
    PingPeer peer(conn);
    wslay_event_callbacks callbacks = { ReceivePingBurst, SendPongBurst, GeneratePingMask, 0, 0, 0, 0 };
    CHECK(wslay_event_context_client_init(&conn->m_Ctx, &callbacks, &peer) == 0);
    wslay_event_msg msg;
    msg.opcode = WSLAY_BINARY_FRAME;
    msg.msg = (const uint8_t*)"queued";
    msg.msg_length = 6;
    for (uint32_t i = 0; i < 256; ++i)
    {
        CHECK(wslay_event_queue_msg(conn->m_Ctx, &msg) == 0);
    }

    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 256);

    peer.m_ReadsLeft = 1;
    peer.m_WritesLeft = 0;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(peer.m_PingsReceived > 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 257);
    CHECK(wslay_event_want_read(conn->m_Ctx));
    CloseConnection(conn);
    OnUpdate(0);
    CHECK(g_Websocket.m_Connections.Empty());
}

struct CapturePeer
{
    WebsocketConnection* m_Connection;
    dmArray<uint8_t>     m_Input;
    dmArray<uint8_t>     m_Output;
    uint32_t             m_InputOffset;
    uint32_t             m_WritesLeft;
    uint32_t             m_MaxWrite;
    bool                 m_Duplex;
    bool                 m_Stage;

    CapturePeer(WebsocketConnection* conn)
    : m_Connection(conn), m_InputOffset(0), m_WritesLeft(0), m_MaxWrite(64 * 1024),
    m_Duplex(false), m_Stage(false)
    {
    }

};

static void AppendBytes(dmArray<uint8_t>* data, const uint8_t* bytes, uint32_t size)
{
    if (data->Remaining() < size)
    {
        uint32_t required = data->Size() + size;
        uint32_t doubled = data->Capacity() * 2;
        data->SetCapacity(required > doubled ? required : doubled);
    }

    data->PushArray(bytes, size);
}

static void AppendPing(CapturePeer* peer, const char* payload)
{
    uint32_t size = strlen(payload);
    CHECK(size <= 125);
    uint8_t header[] = { 0x89, (uint8_t)size };
    AppendBytes(&peer->m_Input, header, sizeof(header));
    AppendBytes(&peer->m_Input, (const uint8_t*)payload, size);
}

static ssize_t ReceiveCaptured(wslay_event_context_ptr ctx, uint8_t* buffer, size_t length, int flags, void* data)
{
    CapturePeer* peer = (CapturePeer*)data;
    if (peer->m_InputOffset == peer->m_Input.Size() || (peer->m_Duplex && !peer->m_Stage))
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }

    uint32_t size = peer->m_Input.Size() - peer->m_InputOffset;
    if (size > length)
    {
        size = length;
    }

    WebsocketConnection* conn = peer->m_Connection;
    CHECK(size <= conn->m_BufferCapacity);
    memcpy(conn->m_Buffer, peer->m_Input.Begin() + peer->m_InputOffset, size);
    conn->m_BufferSize = size;
    conn->m_HasHandshakeData = 1;
    ssize_t received = WSL_RecvCallback(ctx, buffer, length, flags, conn);
    if (received > 0)
    {
        peer->m_InputOffset += received;
    }

    return received;
}

static ssize_t SendCaptured(wslay_event_context_ptr ctx, const uint8_t* buffer, size_t length, int flags, void* data)
{
    CapturePeer* peer = (CapturePeer*)data;
    uint32_t size = length < peer->m_MaxWrite ? length : peer->m_MaxWrite;
    if (peer->m_Duplex && (!peer->m_Stage || peer->m_InputOffset < peer->m_Input.Size() - 65536))
    {
        uint32_t window = peer->m_Stage ? 65536 : 8192;
        uint32_t available = peer->m_Output.Size() < window ? window - peer->m_Output.Size() : 0;
        if (size > available)
        {
            size = available;
        }
    }

    if (peer->m_WritesLeft == 0 || size == 0)
    {
        wslay_event_set_error(ctx, WSLAY_ERR_WOULDBLOCK);
        return -1;
    }

    --peer->m_WritesLeft;
    AppendBytes(&peer->m_Output, buffer, size);
    return size;
}

static void InitCapture(CapturePeer* peer)
{
    wslay_event_callbacks callbacks = { ReceiveCaptured, SendCaptured, GeneratePingMask, 0, 0, 0, 0 };
    CHECK(wslay_event_context_client_init(&peer->m_Connection->m_Ctx, &callbacks, peer) == 0);
}

// Updating a queued reply must preserve a PONG whose header or payload is partially sent.
static void TestPongPayloadAndPartialWrites()
{
    WebsocketConnection* conn = NewConnection();
    CapturePeer peer(conn);
    InitCapture(&peer);
    AppendPing(&peer, "first");
    AppendPing(&peer, "last");
    CHECK(WSL_Poll(conn) == 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 1);
    CHECK(wslay_event_get_queued_msg_length(conn->m_Ctx) == 4);

    peer.m_MaxWrite = 2;
    peer.m_WritesLeft = 1;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(peer.m_Output.Size() == 2);
    AppendPing(&peer, "newest");
    peer.m_WritesLeft = 3;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(peer.m_Output.Size() == 4);
    peer.m_WritesLeft = 2;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(peer.m_Output.Size() == 8); // Header plus the first two payload bytes.
    AppendPing(&peer, "longer!");
    peer.m_WritesLeft = 0;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 2);
    CHECK(wslay_event_get_queued_msg_length(conn->m_Ctx) == 11);

    peer.m_MaxWrite = 64 * 1024;
    peer.m_WritesLeft = 32;
    CHECK(WSL_Poll(conn) == 0);
    const uint8_t expected[] = { 0x8a, 0x84, 0, 0, 0, 0, 'l', 'a', 's', 't',
                                 0x8a, 0x87, 0, 0, 0, 0, 'l', 'o', 'n', 'g', 'e', 'r', '!' };
    CHECK(peer.m_Output.Size() == sizeof(expected));
    CHECK(memcmp(peer.m_Output.Begin(), expected, sizeof(expected)) == 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 0);
    CHECK(wslay_event_get_queued_msg_length(conn->m_Ctx) == 0);
    CloseConnection(conn);
    OnUpdate(0);
}

// Explicit PONGs survive coalescing; empty replies and close cleanup keep queue accounting valid.
static void TestExplicitPongsAndCloseCleanup()
{
    WebsocketConnection* conn = NewConnection();
    CapturePeer peer(conn);
    InitCapture(&peer);
    AppendPing(&peer, "replace");
    conn->m_ReceiveCallsLeft = 32;
    CHECK(wslay_event_recv(conn->m_Ctx) == 0);
    wslay_event_msg msg = { WSLAY_PONG, (const uint8_t*)"manual", 6 };
    CHECK(wslay_event_queue_msg(conn->m_Ctx, &msg) == 0);
    AppendPing(&peer, "");
    conn->m_ReceiveCallsLeft = 32;
    CHECK(wslay_event_recv(conn->m_Ctx) == 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 2);
    CHECK(wslay_event_get_queued_msg_length(conn->m_Ctx) == 6);
    peer.m_WritesLeft = 32;
    CHECK(WSL_Poll(conn) == 0);
    const uint8_t expected[] = { 0x8a, 0x80, 0, 0, 0, 0,
                                 0x8a, 0x86, 0, 0, 0, 0, 'm', 'a', 'n', 'u', 'a', 'l' };
    CHECK(peer.m_Output.Size() == sizeof(expected));
    CHECK(memcmp(peer.m_Output.Begin(), expected, sizeof(expected)) == 0);

    AppendPing(&peer, "discard");
    conn->m_ReceiveCallsLeft = 32;
    CHECK(wslay_event_recv(conn->m_Ctx) == 0);
    CHECK(wslay_event_queue_close(conn->m_Ctx, 1000, 0, 0) == 0);
    peer.m_WritesLeft = 32;
    CHECK(WSL_Poll(conn) == 0);
    CHECK(wslay_event_get_close_sent(conn->m_Ctx));
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 0);
    CHECK(wslay_event_get_queued_msg_length(conn->m_Ctx) == 0);
    AppendPing(&peer, "after-close");
    CHECK(WSL_Poll(conn) == 0);
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 0);
    CloseConnection(conn);
    OnUpdate(0);
}

// PINGs received during a partial application send must not prevent duplex progress.
static void TestPingsDuringDuplexTransfer()
{
    WebsocketConnection* conn = NewConnection();
    CapturePeer peer(conn);
    InitCapture(&peer);
    peer.m_Duplex = true;
    const uint32_t size = 4 * 1024 * 1024;
    dmArray<uint8_t> payload;
    payload.SetCapacity(size);
    payload.SetSize(size);
    memset(payload.Begin(), 'c', size);
    wslay_event_msg msg = { WSLAY_BINARY_FRAME, payload.Begin(), size };
    CHECK(wslay_event_queue_msg(conn->m_Ctx, &msg) == 0);
    peer.m_WritesLeft = 32;
    CHECK(wslay_event_send(conn->m_Ctx) == 0);
    CHECK(peer.m_Output.Size() == 8192);

    for (uint32_t i = 0; i < 256; ++i)
    {
        AppendPing(&peer, "");
    }

    const uint8_t header[] = { 0x82, 127, 0, 0, 0, 0, 0, 0x40, 0, 0 };
    AppendBytes(&peer.m_Input, header, sizeof(header));
    AppendBytes(&peer.m_Input, payload.Begin(), payload.Size());
    peer.m_Stage = true;
    for (uint32_t i = 0; i < 128; ++i)
    {
        peer.m_WritesLeft = 32;
        CHECK(WSL_Poll(conn) == 0);
        CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) <= 3);
    }

    CHECK(peer.m_InputOffset == peer.m_Input.Size());
    CHECK(wslay_event_get_queued_msg_count(conn->m_Ctx) == 0);
    CHECK(peer.m_Output.Size() == 14 + size + 6);
    CHECK(memcmp(peer.m_Output.Begin() + 14, payload.Begin(), size) == 0);
    CHECK(peer.m_Output[14 + size] == 0x8a);
    CloseConnection(conn);
    OnUpdate(0);
}

int main()
{
    g_Websocket.m_BufferSize = 64 * 1024;
    TestUpdateBeforeWorkerStarts();
    TestDisconnectBeforeWorkerStarts();
    TestConcurrentStateUpdates();
    TestRemoveDisconnectedConnections();
    TestPollBudgetYields();
    TestPingReplyCoalescing();
    TestApplicationBacklogAllowsReceive();
    TestPongPayloadAndPartialWrites();
    TestExplicitPongsAndCloseCleanup();
    TestPingsDuringDuplexTransfer();
    puts("WebSocket connection tests passed (10 tests)");
    return 0;
}
