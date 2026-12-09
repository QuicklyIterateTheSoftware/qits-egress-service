package eu.wohlben.qits.egress.proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.vertx.core.AsyncResult;
import io.vertx.core.Future;
import io.vertx.core.Handler;
import io.vertx.core.Promise;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.streams.ReadStream;
import io.vertx.core.streams.WriteStream;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** {@link BoundedPump}'s window, without sockets (qits-3605). */
class BoundedPumpTest {

  private static final int CHUNK = 64 * 1024;

  @Test
  @DisplayName("the reader is paused once the bytes in flight pass the bound, though the queue has room")
  void pausesOnBytesInFlightWhileTheQueueReportsRoom() {
    Reader reader = new Reader();
    Writer writer = new Writer();
    BoundedPump pump = BoundedPump.start(reader, writer, writer::send);

    while (!reader.paused) {
      reader.emit(CHUNK);
      assertTrue(pump.inFlight() <= BoundedPump.IN_FLIGHT + CHUNK, "in flight " + pump.inFlight());
    }
    assertTrue(pump.inFlight() > BoundedPump.IN_FLIGHT);
    assertFalse(writer.full, "the queue never said it was full");

    writer.complete(1);
    assertFalse(reader.paused, "a completed write lets the reader go on");
  }

  @Test
  @DisplayName("a full queue pauses the reader, and its drain resumes it")
  void aFullQueuePausesAndItsDrainResumes() {
    Reader reader = new Reader();
    Writer writer = new Writer();
    BoundedPump.start(reader, writer, writer::send);

    writer.full = true;
    reader.emit(10);
    assertTrue(reader.paused);
    writer.full = false;
    writer.drain.handle(null);
    assertFalse(reader.paused);
  }

  @Test
  @DisplayName("a failed write counts as no longer in flight")
  void aFailedWriteLeavesTheWindow() {
    Reader reader = new Reader();
    Writer writer = new Writer();
    BoundedPump pump = BoundedPump.start(reader, writer, writer::send);

    reader.emit(CHUNK);
    writer.pending.remove(0).fail("gone");
    assertEquals(0, pump.inFlight());
  }

  private static final class Reader implements ReadStream<Buffer> {
    Handler<Buffer> handler;
    boolean paused;

    void emit(int length) {
      handler.handle(Buffer.buffer(new byte[length]));
    }

    @Override
    public ReadStream<Buffer> handler(Handler<Buffer> handler) {
      this.handler = handler;
      return this;
    }

    @Override
    public ReadStream<Buffer> pause() {
      paused = true;
      return this;
    }

    @Override
    public ReadStream<Buffer> resume() {
      paused = false;
      return this;
    }

    @Override
    public ReadStream<Buffer> fetch(long amount) {
      return this;
    }

    @Override
    public ReadStream<Buffer> exceptionHandler(Handler<Throwable> handler) {
      return this;
    }

    @Override
    public ReadStream<Buffer> endHandler(Handler<Void> endHandler) {
      return this;
    }
  }

  /** A writer whose writes complete only when the test says so, and whose queue is never full. */
  private static final class Writer implements WriteStream<Buffer> {
    final List<Promise<Void>> pending = new ArrayList<>();
    boolean full;
    Handler<Void> drain;

    Future<Void> send(Buffer data) {
      Promise<Void> promise = Promise.promise();
      pending.add(promise);
      return promise.future();
    }

    void complete(int count) {
      for (int i = 0; i < count; i++) {
        pending.remove(0).complete();
      }
    }

    @Override
    public Future<Void> write(Buffer data) {
      return send(data);
    }

    @Override
    public void write(Buffer data, Handler<AsyncResult<Void>> handler) {
      send(data).onComplete(handler);
    }

    @Override
    public void end(Handler<AsyncResult<Void>> handler) {}

    @Override
    public WriteStream<Buffer> setWriteQueueMaxSize(int maxSize) {
      return this;
    }

    @Override
    public boolean writeQueueFull() {
      return full;
    }

    @Override
    public WriteStream<Buffer> drainHandler(Handler<Void> handler) {
      this.drain = handler;
      return this;
    }

    @Override
    public WriteStream<Buffer> exceptionHandler(Handler<Throwable> handler) {
      return this;
    }
  }
}
