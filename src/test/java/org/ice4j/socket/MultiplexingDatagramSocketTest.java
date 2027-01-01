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
package org.ice4j.socket;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Tests for {@link MultiplexingDatagramSocket}.
 */
public class MultiplexingDatagramSocketTest
{
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    /**
     * Verifies that datagrams larger than the legacy 1500-byte buffer are not truncated.
     */
    @Test
    @Timeout(10)
    public void receivesDatagramLargerThanLegacyBuffer()
        throws Exception
    {
        try (DatagramSocket peer = new DatagramSocket(0, LOOPBACK);
             MultiplexingDatagramSocket socket
                 = new MultiplexingDatagramSocket(new InetSocketAddress(LOOPBACK, 0)))
        {
            socket.setSoTimeout(2000);

            byte[] payload = new byte[2000];
            for (int i = 0; i < payload.length; i++)
            {
                payload[i] = (byte) i;
            }
            peer.send(
                new DatagramPacket(
                    payload,
                    payload.length,
                    socket.getLocalSocketAddress()));

            DatagramPacket received = new DatagramPacket(new byte[4096], 4096);
            socket.receive(received);
            assertEquals(payload.length, received.getLength());
            assertArrayEquals(
                payload,
                Arrays.copyOf(received.getData(), received.getLength()));
        }
    }
}
