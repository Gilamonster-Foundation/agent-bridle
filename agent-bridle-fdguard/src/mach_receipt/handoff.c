// XPC uses Clang blocks. Keep their lifetimes and the SDK-checked Mach
// ownership calls on this side of the fdguard boundary.
#include <dispatch/dispatch.h>
#include <errno.h>
#include <mach/mach.h>
#include <unistd.h>
#include <xpc/xpc.h>

kern_return_t bridle_port_create(mach_port_t *port) {
    mach_port_options_t options = {.flags = MPO_INSERT_SEND_RIGHT};
    return mach_port_construct(mach_task_self(), &options, 0, port);
}

kern_return_t bridle_port_release(mach_port_t port) {
    // The construct above created one receive right and one local send uref.
    return mach_port_destruct(mach_task_self(), port, -1, 0);
}

// The publisher supplies its own send right. Every other client requests a
// copy. No request ID or broker operation passes through this protocol.
int bridle_handoff(const char *name, mach_port_t *port, int64_t timeout_ns) {
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, timeout_ns);
    const bool publish = *port != MACH_PORT_NULL;
    xpc_connection_t c = xpc_connection_create_mach_service(name, NULL, 0);
    if (!c) return ENOENT;
    xpc_connection_set_event_handler(c, ^(xpc_object_t event) { (void)event; });
    xpc_connection_activate(c);

    xpc_object_t request = xpc_dictionary_create_empty();
    if (publish) xpc_dictionary_set_mach_send(request, "inbox", *port);

    // The reply block can outlive a timed-out caller. It owns both references
    // until XPC delivers the reply or cancellation and never touches *port.
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    xpc_object_t box = xpc_dictionary_create_empty();
    dispatch_retain(done);
    xpc_retain(box);
    xpc_connection_send_message_with_reply(c, request, NULL, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY)
            xpc_dictionary_set_value(box, "reply", event);
        dispatch_semaphore_signal(done);
        dispatch_release(done);
        xpc_release(box);
    });
    xpc_release(request);

    int result = ETIMEDOUT;
    if (!dispatch_semaphore_wait(done, deadline)) {
        xpc_object_t reply = xpc_dictionary_get_value(box, "reply");
        result = ENOENT;
        if (reply && publish) {
            if (xpc_dictionary_get_bool(reply, "ready")) result = 0;
        } else if (reply) {
            mach_port_t copy = xpc_dictionary_copy_mach_send(reply, "inbox");
            if (MACH_PORT_VALID(copy)) {
                *port = copy;
                result = 0;
            }
        }
    }
    xpc_connection_cancel(c);
    xpc_release(c);
    dispatch_release(done);
    xpc_release(box);
    return result;
}

// A single-use launchd job serves exactly one invocation. All event handlers
// run on this serial queue. The supervisor still verifies every Mach trailer.
static mach_port_t inbox;
static dispatch_source_t lifetime;

static void accept_peer(xpc_connection_t peer, dispatch_queue_t queue, pid_t owner) {
    xpc_connection_set_target_queue(peer, queue);
    xpc_connection_set_event_handler(peer, ^(xpc_object_t request) {
        if (xpc_get_type(request) != XPC_TYPE_DICTIONARY ||
            xpc_connection_get_euid(peer) != geteuid()) return;
        xpc_object_t reply = xpc_dictionary_create_reply(request);
        if (!reply) return;
        if (xpc_dictionary_get_value(request, "inbox")) {
            if (!inbox && xpc_connection_get_pid(peer) == owner) {
                mach_port_t port = xpc_dictionary_copy_mach_send(request, "inbox");
                if (MACH_PORT_VALID(port)) {
                    inbox = port;
                    // A crashed supervisor cannot leave a live service behind.
                    lifetime = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_SEND,
                                                      inbox, DISPATCH_MACH_SEND_DEAD, queue);
                    if (!lifetime) _exit(1);
                    dispatch_source_set_event_handler(lifetime, ^{ _exit(0); });
                    dispatch_activate(lifetime);
                    xpc_dictionary_set_bool(reply, "ready", true);
                }
            }
        } else if (inbox) {
            xpc_dictionary_set_mach_send(reply, "inbox", inbox);
        }
        xpc_connection_send_message(peer, reply);
        xpc_release(reply);
    });
    xpc_connection_activate(peer);
}

int bridle_serve(const char *name, pid_t owner) {
    dispatch_queue_t queue = dispatch_queue_create("bridle.receipts", DISPATCH_QUEUE_SERIAL);
    xpc_connection_t listener = xpc_connection_create_mach_service(
        name, queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener) {
        dispatch_release(queue);
        return 1;
    }
    xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_CONNECTION) accept_peer(event, queue, owner);
        else if (xpc_get_type(event) == XPC_TYPE_ERROR) _exit(1);
    });
    // Also retire a job whose publisher died during setup.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC), queue, ^{
        if (!inbox) _exit(1);
    });
    xpc_connection_activate(listener);
    dispatch_semaphore_wait(dispatch_semaphore_create(0), DISPATCH_TIME_FOREVER);
    return 1;
}
