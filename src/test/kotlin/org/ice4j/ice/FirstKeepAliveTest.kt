/*
 * Copyright @ 2026 - present 8x8, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.ice4j.ice

import io.kotest.matchers.longs.shouldBeGreaterThanOrEqual
import io.kotest.matchers.longs.shouldBeLessThan
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import org.ice4j.ConfigTest
import org.ice4j.Transport
import org.ice4j.TransportAddress
import org.ice4j.message.Message
import org.ice4j.socket.IceUdpSocketWrapper
import org.ice4j.socket.MultiplexingDatagramSocket
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.TimeUnit

/**
 * Tests when the agent sends its first keep-alive after it enters the COMPLETED state: one interval after its last
 * connectivity check on the selected pair, and not immediately.
 *
 * The tests measure real time, with an interval of 1 second. With the default randomization, the time between two
 * keep-alives is between 0.8 and 1.2 seconds. The upper limits in the tests leave 0.6 seconds for delays in the
 * scheduling.
 */
class FirstKeepAliveTest : ConfigTest() {
    init {
        context("When the agent has sent no check on the selected pair") {
            withNewConfig(CONFIG) {
                val fixture = Fixture()
                try {
                    fixture.complete()

                    should("send the first keep-alive one interval after it has completed") {
                        val first = fixture.receive(Message.BINDING_INDICATION)
                        millisBetween(fixture.completed, first) shouldBeGreaterThanOrEqual 800
                        millisBetween(fixture.completed, first) shouldBeLessThan 1800

                        fixture.shouldSendTheNextKeepAliveOneIntervalAfter(first)
                    }
                } finally {
                    fixture.close()
                }
            }
        }
        context("When the agent has sent its last check less than one interval before it completes") {
            withNewConfig(CONFIG) {
                val fixture = Fixture()
                try {
                    fixture.pair.setCheckSent()
                    val checkSent = System.nanoTime()
                    Thread.sleep(600)
                    fixture.complete()

                    should("send the first keep-alive one interval after the check") {
                        val first = fixture.receive(Message.BINDING_INDICATION)
                        millisBetween(checkSent, first) shouldBeGreaterThanOrEqual 800
                        // Less than the shortest interval after the agent has completed.
                        millisBetween(fixture.completed, first) shouldBeLessThan 800

                        fixture.shouldSendTheNextKeepAliveOneIntervalAfter(first)
                    }
                } finally {
                    fixture.close()
                }
            }
        }
        context("When the agent has sent its last check more than one interval before it completes") {
            withNewConfig(CONFIG) {
                val fixture = Fixture()
                try {
                    fixture.pair.setCheckSent()
                    Thread.sleep(1500)
                    fixture.complete()

                    should("send the first keep-alive immediately") {
                        val first = fixture.receive(Message.BINDING_INDICATION)
                        // Less than the shortest interval after the agent has completed.
                        millisBetween(fixture.completed, first) shouldBeLessThan 800

                        fixture.shouldSendTheNextKeepAliveOneIntervalAfter(first)
                    }
                } finally {
                    fixture.close()
                }
            }
        }
        context("When the agent does consent freshness") {
            withNewConfig(CONFIG) {
                val fixture = Fixture()
                try {
                    fixture.agent.setPerformConsentFreshness(true)
                    // The agent needs the credentials of the remote agent to send a Binding request.
                    fixture.stream.remoteUfrag = "remote"
                    fixture.stream.remotePassword = "remotepassword"
                    fixture.complete()

                    should("send the first consent check one interval after it has completed") {
                        fixture.pair.timeSinceLastCheckSent shouldBe null

                        val first = fixture.receive(Message.BINDING_REQUEST)
                        millisBetween(fixture.completed, first) shouldBeGreaterThanOrEqual 800
                        millisBetween(fixture.completed, first) shouldBeLessThan 1800

                        // The agent records the consent check as a check on the pair. It does so after it has sent
                        // the request, so the request can arrive here first. The remote socket sends no response,
                        // so the next datagrams are retransmissions, and the test does not measure them.
                        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                        while (fixture.pair.timeSinceLastCheckSent == null && System.nanoTime() < deadline) {
                            Thread.sleep(10)
                        }
                        fixture.pair.timeSinceLastCheckSent shouldNotBe null
                    }
                } finally {
                    fixture.close()
                }
            }
        }
    }

    /**
     * An agent with one pair between two sockets on the loopback interface. The agent is in the state which it has
     * when its checks are running. No checks run: [complete] sets the state which the checks would produce.
     */
    private class Fixture {
        private val loopback = InetAddress.getLoopbackAddress()
        private val localSocket = MultiplexingDatagramSocket(0, loopback)
        private val remoteSocket = DatagramSocket(0, loopback)

        // The agent reads the interval when it is created, so the fixture must be created inside withNewConfig.
        val agent = Agent("test", null)
        val stream: IceMediaStream = agent.createMediaStream("stream")

        // Create the component directly on the stream rather than via Agent.createComponent(), which would harvest
        // candidates on the real network interfaces.
        private val component = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false)
        val pair: CandidatePair

        /** The time ([System.nanoTime]) directly before the agent entered the COMPLETED state. */
        var completed = 0L
            private set

        init {
            val host = HostCandidate(IceUdpSocketWrapper(localSocket), component)
            agent.stunStack.addSocket(host.getStunSocket(null))
            component.addLocalCandidate(host) shouldBe true
            val remote = RemoteCandidate(
                TransportAddress(loopback, remoteSocket.localPort, Transport.UDP),
                component,
                CandidateType.HOST_CANDIDATE,
                "1",
                1000,
                null
            )
            pair = agent.createCandidatePair(host, remote)
            stream.addToCheckList(pair)
            setAgentState(IceProcessingState.RUNNING)
            remoteSocket.soTimeout = 5000
        }

        /** Selects the pair and completes the check list, as the checks do, so that the agent completes. */
        fun complete() {
            pair.setStateSucceeded()
            val succeeded = System.currentTimeMillis()
            stream.addToValidList(pair)
            // The agent can select the pair some time after the check has succeeded.
            Thread.sleep(50)
            component.setSelectedPair(pair)
            // The consent time is the time of the success, and not the time of the selection.
            (succeeded - pair.consentFreshness) shouldBeLessThan 40
            (succeeded - pair.consentFreshness) shouldBeGreaterThanOrEqual 0
            stream.checkList.state = CheckListState.COMPLETED

            completed = System.nanoTime()
            agent.checkListStatesUpdated()
            agent.state shouldBe IceProcessingState.COMPLETED
        }

        /**
         * Receives the next datagram which the agent sends to the remote socket, and checks its STUN message type.
         * It fails if no datagram arrives in 5 seconds. Returns the time ([System.nanoTime]) of the receipt.
         */
        fun receive(messageType: Char): Long {
            val packet = DatagramPacket(ByteArray(1500), 1500)
            remoteSocket.receive(packet)
            val time = System.nanoTime()
            Message.decode(packet.data, packet.offset, packet.length).messageType shouldBe messageType
            return time
        }

        fun shouldSendTheNextKeepAliveOneIntervalAfter(previous: Long) {
            val next = receive(Message.BINDING_INDICATION)
            // The time of the receipt of the previous keep-alive can be late, so the lower limit is below 800.
            millisBetween(previous, next) shouldBeGreaterThanOrEqual 700
            millisBetween(previous, next) shouldBeLessThan 1800
        }

        fun close() {
            agent.free()
            localSocket.close()
            remoteSocket.close()
        }

        private fun setAgentState(state: IceProcessingState) {
            val field = Agent::class.java.getDeclaredField("state")
            field.isAccessible = true
            field.set(agent, state)
        }
    }

    companion object {
        private const val CONFIG = "ice4j.consent-freshness.interval = 1 second"

        private fun millisBetween(start: Long, end: Long): Long = TimeUnit.NANOSECONDS.toMillis(end - start)
    }
}
