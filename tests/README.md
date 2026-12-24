# Native connection regression tests

These tests use the real Defold SDK, mutexes and threads. They exercise connection lifetime and concurrent state updates, bounded polling, coalesced automatic PONGs, payload preservation across partial writes, explicit PONGs, close cleanup, and PINGs during duplex transfers. No server is required.

From a configured Defold engine build shell, with this extension checkout next to the Defold checkout:

```sh
cmake -S . -B tmp/websocket-tests/build \
  -DDEFOLD_BUILD_HOME="$PWD/tmp/websocket-tests" \
  -DCMAKE_PROJECT_defold_engine_INCLUDE="$PWD/../extension-websocket/tests/connection.cmake"
cmake --build tmp/websocket-tests/build --target test_websocket_connection -j 8
tmp/websocket-tests/engine/engine/build/arm64-macos/test_websocket_connection
```

Replace `arm64-macos` with the native target platform. Use `-DWITH_ASAN=ON` for memory checks, or a separate build directory with `-DWITH_TSAN=ON` for race checks.

The backpressure integration tests need a native player built with this extension, a matching `bob.jar`, and permission to open loopback sockets:

```sh
python3 tests/test_backpressure.py --engine /path/to/dmengine --bob /path/to/bob.jar
```

The seven local-peer cases check handshake timeout and cancellation, resumed handshake bytes and a 2 MiB echo, continuous empty-frame traffic, an 8,192-PING burst with matching latest PONG payload, simultaneous 4 MiB transfers, and PINGs arriving during a partial duplex send. Timers must remain responsive in every case. Add `--tls` to run over WSS (requires OpenSSL to create a temporary test certificate). Use `--platform` for native platforms other than `arm64-macos`.

Automatic replies retain only the latest unsent PONG, as permitted by [RFC 6455 section 5.5.3](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.3). An in-flight PONG and explicitly queued PONGs remain intact.
