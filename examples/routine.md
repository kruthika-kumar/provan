# The middleware guide now names the route

No request proposed · Agent review · Pinned excerpts · Interpretation and reported results unverified

One documentation line changes. WebSocketRoute accepts middleware. WebSocket represents the connection.

**Intent** Name the constructor that takes route middleware.

**Attribution** Starlette · middleware guide diff

**Limits** Documentation and constructors only. No runtime or CI evidence.

Only committed files are shown. Check that the branch still points to this revision.

```text
Report SHA-256 e010a158e2daf0a53f33ae6b610c170272a045e57e13f3a4f7665f237f25252a
base 0f08970e5cce0aec4fc1cea7447c262d741795eb · tree 2e433f168ba27e22cc9119f540ff8917e2907ca8
merge 0f08970e5cce0aec4fc1cea7447c262d741795eb · tree 2e433f168ba27e22cc9119f540ff8917e2907ca8
head 12550f1f65e29212329107578e1af85ed902b5b9 · tree 8d47c68946b79340694759386ff99462c13af1b4
```

## Git excerpts with the agent’s interpretation

### guide · Corrected wording.

head 12550f1f65e29212329107578e1af85ed902b5b9 · docs/middleware.md&#58;923–923 · blob 03c87aa3f2faaf198fd8ac200c1b34591b633f4a

```text
The `Route` and `WebSocketRoute` classes also accept a `middleware` argument, which allows you to apply middleware to a single route:
```

### route · The route accepts middleware.

head 12550f1f65e29212329107578e1af85ed902b5b9 · starlette/routing.py&#58;306–314 · blob cfcda04d121be9c20407bb7b6a4a39ff3b0c674d

```text
class WebSocketRoute(BaseRoute):
    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        name: str | None = None,
        middleware: Sequence[Middleware] | None = None,
    ) -> None:
```

### old · Previous wording.

merge 0f08970e5cce0aec4fc1cea7447c262d741795eb · docs/middleware.md&#58;923–923 · blob 428df2dcedc99682e554112266f6f72298faa458

```text
The `Route`/`WebSocket` class also accepts a `middleware` argument, which allows you to apply middleware to a single route:
```

### socket · The socket takes connection arguments.

head 12550f1f65e29212329107578e1af85ed902b5b9 · starlette/websockets.py&#58;32–34 · blob cf48e87ea07d35b63a9e79ab54bc6b575c1a0d83

```text
class WebSocket(HTTPConnection[StateT]):
    def __init__(self, scope: Scope, receive: Receive, send: Send) -> None:
        super().__init__(scope)
```
