"""Original deterministic C-driver consumer vectors. No sockets, sleeps or clock adjustment.
Run with a freshly built OPENIEC61850_LIBRARY and bindings/python on PYTHONPATH.
"""
import os
import struct
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest
import openiec61850 as iec
from openiec61850_sntp import SntpClient, SntpCallbackError, SntpError, SntpPool, SntpSource

class Driver:
    def __init__(self):
        self.sent = None
        self.now = 0
        self.dropped = 0
        self.kiss = None
    def transmit(self, packet):
        self.sent = packet
        return True
    def receive(self, capacity):
        if self.sent is None: return None
        request, self.sent = self.sent, None
        reply = bytearray(48)
        reply[0], reply[1] = (request[0] & 0x38) | 4, 0 if self.kiss else 2
        reply[12:16] = self.kiss or b"TEST"
        reply[24:32] = request[40:48]
        if not self.kiss:
            reply[32:40] = request[40:48]
            reply[40:48] = request[40:48]
        return bytes(reply)
    def destroy(self): self.dropped += 1
    def create(self, library, **options):
        return SntpClient(library, receive=self.receive, transmit=self.transmit,
            monotonic_ms=lambda: self.now, ntp_timestamp=lambda: 0xe0000000 << 32,
            destroy=self.destroy, **options)

class NativeSntp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = iec.Library(os.environ["OPENIEC61850_LIBRARY"])
    def test_pool_mixed_versions_quorum_ownership_and_cooldown(self):
        drivers = [Driver(), Driver()]
        sources = [SntpSource(d.receive,d.transmit,d.destroy,protocol_version=3+i) for i,d in enumerate(drivers)]
        options = dict(monotonic_ms=lambda: 0, ntp_timestamp=lambda: 0xe0000000 << 32,
            min_agree=2,max_age_ms=1000,max_distance_q32=1 << 32)
        with self.assertRaises(SntpError): SntpPool(self.library,sources,**(options | dict(min_agree=3)))
        self.assertEqual([d.dropped for d in drivers],[0,0])
        with SntpPool(self.library,sources,**options) as pool:
            self.assertTrue(pool.start(1000).running)
            for i,d in enumerate(drivers):
                self.assertEqual(pool.poll(1000).source,i)
                self.assertEqual(pool.poll(1000).query.event,2)
                self.assertEqual(d.sent[0],0x1b if i==0 else 0x23)
                self.assertEqual(pool.poll(1000).query.event,6)
            result=pool.poll(1000)
            self.assertEqual((result.action,result.selection_error,result.agreeing,result.source),(4,0,2,0))
            self.assertEqual(result.query.sample.reference_id,b"TEST")
            self.assertEqual(result.query.next_allowed_ms,15000)
            idle = pool.poll(1000)
            self.assertEqual((idle.query.status, idle.query.error, idle.running, idle.source),
                             (6, 3, False, None))
            rejected = pool.start(0)
            self.assertEqual((rejected.query.error, rejected.running, rejected.source),
                             (7, False, None))
            pool.start(1000)
            self.assertEqual(pool.poll(1000).query.error,5)
            self.assertEqual(pool.poll(1000).query.error,5)
            self.assertEqual(pool.poll(1000).selection_error,2)
        pool.close()
        self.assertEqual([d.dropped for d in drivers],[1,1])
        self.assertEqual(result.query.sample.reference_id, b"TEST")
        with self.assertRaises(RuntimeError): pool.poll(1000)
    def test_pool_deadline_at_uint64_limit(self):
        maximum = (1 << 64) - 1
        driver = Driver()
        driver.now = maximum - 99
        with SntpPool(self.library, [SntpSource(driver.receive, driver.transmit, driver.destroy)],
                      monotonic_ms=lambda: driver.now, ntp_timestamp=lambda: 0xe0000000 << 32,
                      min_agree=1, max_age_ms=1000, max_distance_q32=1 << 32,
                      timeout_ms=100) as pool:
            with self.assertRaises(ValueError):
                pool.start(maximum + 1)
            self.assertTrue(pool.start(maximum).running)
            self.assertEqual(pool.poll(maximum).peer_deadline_ms, maximum)
            self.assertEqual(pool.poll(maximum).query.event, 2)
            driver.now = maximum - 1
            self.assertEqual(pool.poll(maximum).query.event, 6)
            selected = pool.poll(maximum)
            self.assertEqual((selected.action, selected.received_ms, selected.query.next_allowed_ms),
                             (4, maximum - 1, maximum))
        self.assertEqual(driver.dropped, 1)
    def test_pool_late_peer_does_not_prevent_selection(self):
        first, second = Driver(), Driver()
        ticks = iter(())
        now = 0

        def clock():
            nonlocal now
            now = next(ticks, now)
            return now

        sources = [SntpSource(d.receive, d.transmit, d.destroy) for d in (first, second)]
        with SntpPool(self.library, sources, monotonic_ms=clock,
                      ntp_timestamp=lambda: 0xe0000000 << 32, min_agree=1,
                      max_age_ms=1000, max_distance_q32=1 << 32, timeout_ms=100) as pool:
            pool.start(1000)
            self.assertEqual(pool.poll(1000).source, 0)
            self.assertEqual(pool.poll(1000).query.event, 2)
            ticks = iter((1, 2, 3, 4, 100))
            late = pool.poll(1000)
            self.assertEqual((late.action, late.source, late.query.error), (3, 0, 7))
            self.assertTrue(late.running)
            self.assertIsNone(late.query.sample)
            self.assertIsNone(second.sent)
            self.assertEqual(pool.poll(1000).source, 1)
            self.assertEqual(pool.poll(1000).query.event, 2)
            self.assertEqual(pool.poll(1000).query.event, 6)
            result = pool.poll(1000)
            self.assertEqual((result.action, result.source, result.agreeing), (4, 1, 1))
        self.assertEqual((first.dropped, second.dropped), (1, 1))

    def test_pool_callback_failure_and_reentry_stop_the_whole_round(self):
        driver=Driver(); holder={}
        def bad_send(packet):
            holder["pool"].poll(1000)
            return True
        pool=SntpPool(self.library,[SntpSource(driver.receive,bad_send,driver.destroy)],
            monotonic_ms=lambda: 0,ntp_timestamp=lambda: 0xe0000000 << 32,
            min_agree=1,max_age_ms=1000,max_distance_q32=1 << 32)
        holder["pool"]=pool
        pool.start(1000);pool.poll(1000)
        with self.assertRaises(SntpCallbackError): pool.poll(1000)
        self.assertFalse(pool.stop().running)
        pool.close();self.assertEqual(driver.dropped,1)
    def test_pool_clock_failure_prevents_io_on_another_source(self):
        first, second = Driver(), Driver()
        failed = False
        def clock():
            if failed: raise LookupError("clock unavailable")
            return 0
        sources = [SntpSource(d.receive, d.transmit, d.destroy) for d in (first, second)]
        with SntpPool(self.library, sources, monotonic_ms=clock,
                      ntp_timestamp=lambda: 0xe0000000 << 32, min_agree=1,
                      max_age_ms=1000, max_distance_q32=1 << 32) as pool:
            pool.start(1000)
            for event in (None, 2, 6):
                result = pool.poll(1000)
                if event is not None: self.assertEqual(result.query.event, event)
            self.assertEqual(pool.poll(1000).source, 1)
            failed = True
            with self.assertRaises(SntpCallbackError) as error: pool.poll(1000)
            self.assertIsInstance(error.exception.__cause__, LookupError)
            self.assertIsNone(second.sent)
            self.assertFalse(pool.stop().running)
        self.assertEqual((first.dropped, second.dropped), (1, 1))
    def test_concurrent_poll_and_close_cannot_interrupt_driver(self):
        driver = Driver()
        entered, released = Event(), Event()
        def send(packet):
            entered.set()
            if not released.wait(5): raise TimeoutError("test driver was not released")
            return driver.transmit(packet)
        with SntpPool(self.library, [SntpSource(driver.receive, send, driver.destroy)],
                      monotonic_ms=lambda: 0, ntp_timestamp=lambda: 0xe0000000 << 32,
                      min_agree=1, max_age_ms=1000, max_distance_q32=1 << 32) as pool:
            pool.start(1000)
            pool.poll(1000)
            with ThreadPoolExecutor(max_workers=1) as worker:
                pending = worker.submit(pool.poll, 1000)
                try:
                    self.assertTrue(entered.wait(5))
                    with self.assertRaisesRegex(RuntimeError, "busy"): pool.poll(1000)
                    with self.assertRaisesRegex(RuntimeError, "busy"): pool.close()
                    self.assertEqual(driver.dropped, 0)
                finally:
                    released.set()
                self.assertEqual(pending.result(timeout=5).query.event, 2)
        self.assertEqual(driver.dropped, 1)
    def test_copied_sample_and_exactly_once_release(self):
        driver = Driver()
        client = driver.create(self.library)
        self.assertEqual(client.begin(1000).status, 0)
        self.assertEqual(client.poll(1000).event, 2)
        result = client.poll(1000)
        self.assertEqual(result.event, 6)
        self.assertEqual(result.sample.reference_id, b"TEST")
        self.assertEqual(result.sample.offset_q32, 0)
        client.close(); client.close()
        self.assertEqual(driver.dropped, 1)
        self.assertEqual(result.sample.stratum, 2)
        with self.assertRaises(RuntimeError): client.poll(1000)
    def test_explicit_version3_and_invalid_version_preserve_ownership(self):
        driver = Driver()
        for version in (0, 2, 5, True, 3.0):
            with self.assertRaises(ValueError): driver.create(self.library, protocol_version=version)
        self.assertEqual(driver.dropped, 0)
        with driver.create(self.library, protocol_version=3) as client:
            client.begin(1000)
            self.assertEqual(client.poll(1000).event, 2)
            self.assertEqual(driver.sent[0], 0x1b)
            self.assertEqual(client.poll(1000).event, 6)
            self.assertTrue(client.start_schedule(15000, 1000).running)
            self.assertEqual(client.poll_schedule().action, 1)
            client.stop_schedule()
        self.assertEqual(driver.dropped, 1)

    def test_rate_cooldown_survives_cancel(self):
        driver = Driver(); driver.kiss = b"RATE"
        with driver.create(self.library) as client:
            client.begin(1000); client.poll(1000)
            result = client.poll(1000)
            self.assertEqual(result.event, 5)
            self.assertEqual(result.kiss_code, b"RATE")
            self.assertGreater(result.next_allowed_ms, driver.now)
            client.cancel()
            self.assertEqual(client.begin(1000).error, 5)
    def test_callback_exception_does_not_unwind_through_c(self):
        driver = Driver()
        def failure(_): raise ValueError("original driver failure")
        with SntpClient(self.library, receive=driver.receive, transmit=failure,
                monotonic_ms=lambda: 0, ntp_timestamp=lambda: 1 << 32,
                destroy=driver.destroy) as client:
            client.begin(1000)
            with self.assertRaises(SntpCallbackError) as caught: client.poll(1000)
            self.assertIsInstance(caught.exception.cause, ValueError)
        self.assertEqual(driver.dropped, 1)
    def test_recurring_mode_uses_native_schedule_and_rejects_manual_interleaving(self):
        driver = Driver()
        with driver.create(self.library) as client:
            self.assertTrue(client.start_schedule(15000, 1000).running)
            admitted = client.poll_schedule()
            self.assertEqual(admitted.action, 2)
            self.assertEqual(admitted.deadline_ms, 1000)
            self.assertEqual(client.begin(1000).error, 2)
            self.assertEqual(client.poll_schedule().query.event, 2)
            self.assertEqual(client.poll_schedule().query.event, 6)
            waiting = client.poll_schedule()
            self.assertEqual(waiting.action, 1)
            self.assertEqual(waiting.next_due_ms, 15000)
            self.assertFalse(client.stop_schedule().running)
            self.assertEqual(client.begin(1000).error, 5)
    def test_recurring_timer_overflow_preserves_last_sample(self):
        maximum = (1 << 64) - 1
        driver = Driver()
        driver.now = maximum - 99
        with driver.create(self.library) as client:
            client.start_schedule(15000, 100)
            refused = client.poll_schedule()
            self.assertEqual(refused.query.error, 1)
            self.assertFalse(refused.running)
            self.assertIsNone(driver.sent)
            client.start_schedule(15000, 99)
            self.assertEqual(client.poll_schedule().deadline_ms, maximum)
            self.assertEqual(client.poll_schedule().query.event, 2)
            driver.now = maximum - 1
            completed = client.poll_schedule()
            self.assertEqual((completed.action, completed.query.event), (3, 6))
            self.assertEqual(completed.query.sample.reference_id, b"TEST")
            self.assertEqual(completed.query.next_allowed_ms, maximum)
            self.assertEqual((completed.running, completed.next_due_ms, completed.deadline_ms),
                             (False, 0, 0))
            self.assertEqual(client.poll_schedule().action, 0)
        self.assertEqual(driver.dropped, 1)

    def test_failed_creation_keeps_context_and_unsigned_arguments_do_not_wrap(self):
        driver = Driver()
        with self.assertRaises(SntpError): driver.create(self.library, max_rejected_packets=0)
        self.assertEqual(driver.dropped, 0)
        with self.assertRaises(ValueError): driver.create(self.library, min_interval_ms=-1)
        with driver.create(self.library) as client:
            with self.assertRaises(ValueError): client.begin(-1)
            self.assertEqual(client.begin(1000).status, 0)

if __name__ == "__main__": unittest.main()
