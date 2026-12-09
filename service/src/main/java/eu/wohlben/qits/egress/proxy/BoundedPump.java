package eu.wohlben.qits.egress.proxy;

import io.vertx.core.Context;
import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.streams.ReadStream;
import io.vertx.core.streams.WriteStream;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * One direction of a byte pipe between two Vert.x streams, with a bound on the bytes in flight
 * (qits-3605, after qits-3558's {@code BackpressuredOutputStream} in qits-registries).
 *
 * <p><b>{@code writeQueueFull()} alone does not bound the heap.</b> Vert.x answers it from Netty's
 * channel writability, which counts only what has reached the channel. The two sockets of a pipe
 * usually sit on different event loops, and a write from the reader's loop first waits as a task in
 * the writer's loop's queue, uncounted. Behind a busy writer loop (TLS for many connections, a
 * garbage collection), a reader that checks only {@code writeQueueFull()} keeps reading at the
 * source's speed and the queued buffers fill the heap.
 *
 * <p>So this counts its own bytes in flight: handed to the writer and not yet completed, which is
 * when Netty has passed them to the socket. Over {@link #IN_FLIGHT}, or with the writer's queue
 * full, the reader is paused; a completed write or a drain lets it go on. One direction thus holds
 * at most {@code IN_FLIGHT} plus one read (64 KiB) in this process.
 *
 * <p>Pausing and resuming run on the reader's own context, so the decision and the reader's state
 * never race; a completion or a drain on the writer's loop schedules it there.
 */
final class BoundedPump {

  /** The most bytes one direction may have handed to its writer and not seen written: 512 KiB. */
  static final long IN_FLIGHT = 512L * 1024;

  private final ReadStream<Buffer> from;
  private final WriteStream<Buffer> to;
  private final Function<Buffer, Future<Void>> write;
  private final AtomicLong inFlight = new AtomicLong();

  /** The reader's context, known from its first buffer; null until then. */
  private volatile Context reader;

  /** Whether this pump paused the reader. Only touched on the reader's context. */
  private boolean paused;

  private BoundedPump(
      ReadStream<Buffer> from, WriteStream<Buffer> to, Function<Buffer, Future<Void>> write) {
    this.from = from;
    this.to = to;
    this.write = write;
  }

  /**
   * Pumps {@code from} into {@code to} through {@code write} (a socket's {@code write}, or a
   * websocket's {@code writeBinaryMessage}). Sets {@code from}'s handler and {@code to}'s drain
   * handler; ending and closing stay the caller's.
   */
  static BoundedPump start(
      ReadStream<Buffer> from, WriteStream<Buffer> to, Function<Buffer, Future<Void>> write) {
    BoundedPump pump = new BoundedPump(from, to, write);
    to.drainHandler(drained -> pump.wake());
    from.handler(pump::forward);
    return pump;
  }

  /** The bytes handed to the writer whose write has not completed. */
  long inFlight() {
    return inFlight.get();
  }

  void forward(Buffer data) {
    if (reader == null) {
      reader = Vertx.currentContext();
    }
    int length = data.length();
    inFlight.addAndGet(length);
    Future<Void> written;
    try {
      written = write.apply(data);
    } catch (IllegalStateException closed) {
      // A websocket closed under the pipe throws rather than failing the write; its close
      // handler ends the pipe.
      written = Future.failedFuture(closed);
    }
    written.onComplete(
        done -> {
          inFlight.addAndGet(-length);
          wake();
        });
    settle();
  }

  /** Re-decide on the reader's context: from a completion or a drain on the writer's loop. */
  private void wake() {
    Context context = reader;
    if (context == null) {
      settle();
    } else {
      context.runOnContext(v -> settle());
    }
  }

  private void settle() {
    boolean behind = inFlight.get() > IN_FLIGHT || writerFull();
    if (behind && !paused) {
      paused = true;
      from.pause();
    } else if (!behind && paused) {
      paused = false;
      from.resume();
    }
  }

  /** The writer's queue is full, or the writer is closed: a closed websocket throws here. */
  private boolean writerFull() {
    try {
      return to.writeQueueFull();
    } catch (IllegalStateException closed) {
      return true;
    }
  }
}
