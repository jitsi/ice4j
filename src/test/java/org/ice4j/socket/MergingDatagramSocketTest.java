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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import org.jitsi.utils.logging2.LoggerImpl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * Tests for {@link MergingDatagramSocket}.
 */
public class MergingDatagramSocketTest
{
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private static void closeQuietly(DatagramSocket socket)
    {
        if (socket != null)
        {
            socket.close();
        }
    }

    /**
     * Verifies that a packet rejected by {@link MergingDatagramSocket#accept(DatagramPacket)}
     * does not become the active socket used for sending.
     */
    @Test
    @Timeout(10)
    public void discardedPacketDoesNotChangeActiveSocket()
        throws Exception
    {
        DatagramSocket acceptedUnderlying = new DatagramSocket(0, LOOPBACK);
        DatagramSocket rejectedUnderlying = new DatagramSocket(0, LOOPBACK);
        DatagramSocket acceptedPeer = new DatagramSocket(0, LOOPBACK);
        DatagramSocket rejectedPeer = new DatagramSocket(0, LOOPBACK);
        MergingDatagramSocket merging = null;
        try
        {
            final int acceptedPeerPort = acceptedPeer.getLocalPort();
            final MergingDatagramSocket socket
                = new MergingDatagramSocket(new LoggerImpl("MergingDatagramSocketTest"))
                {
                    @Override
                    protected boolean accept(DatagramPacket p)
                    {
                        return p.getPort() == acceptedPeerPort;
                    }
                };
            merging = socket;
            socket.add(acceptedUnderlying);
            socket.add(rejectedUnderlying);

            byte[] acceptedPayload = new byte[] { 1, 2, 3 };
            acceptedPeer.send(
                new DatagramPacket(
                    acceptedPayload,
                    acceptedPayload.length,
                    acceptedUnderlying.getLocalSocketAddress()));

            DatagramPacket received = new DatagramPacket(new byte[128], 128);
            socket.receive(received);
            assertEquals(acceptedPayload.length, received.getLength());
            assertEquals(acceptedPeerPort, received.getPort());

            byte[] rejectedPayload = new byte[] { 4, 5, 6 };
            rejectedPeer.send(
                new DatagramPacket(
                    rejectedPayload,
                    rejectedPayload.length,
                    rejectedUnderlying.getLocalSocketAddress()));

            socket.setSoTimeout(200);
            assertThrows(
                SocketTimeoutException.class,
                () -> socket.receive(new DatagramPacket(new byte[128], 128)));

            byte[] outboundPayload = new byte[] { 7, 8, 9 };
            socket.send(new DatagramPacket(outboundPayload, outboundPayload.length));

            acceptedPeer.setSoTimeout(2000);
            DatagramPacket forwarded = new DatagramPacket(new byte[16], 16);
            acceptedPeer.receive(forwarded);
            assertArrayEquals(
                outboundPayload,
                Arrays.copyOf(forwarded.getData(), forwarded.getLength()));
        }
        finally
        {
            closeQuietly(merging);
            closeQuietly(acceptedUnderlying);
            closeQuietly(rejectedUnderlying);
            closeQuietly(acceptedPeer);
            closeQuietly(rejectedPeer);
        }
    }

    /**
     * Verifies that datagrams larger than the legacy 1500-byte buffer are not truncated.
     */
    @Test
    @Timeout(10)
    public void receivesDatagramLargerThanLegacyBuffer()
        throws Exception
    {
        DatagramSocket underlying = new DatagramSocket(0, LOOPBACK);
        DatagramSocket peer = new DatagramSocket(0, LOOPBACK);
        MergingDatagramSocket merging = null;
        try
        {
            merging = new MergingDatagramSocket(new LoggerImpl("MergingDatagramSocketTest"));
            merging.add(underlying);
            merging.setSoTimeout(2000);

            byte[] payload = new byte[2000];
            for (int i = 0; i < payload.length; i++)
            {
                payload[i] = (byte) i;
            }
            peer.send(
                new DatagramPacket(
                    payload,
                    payload.length,
                    underlying.getLocalSocketAddress()));

            DatagramPacket received = new DatagramPacket(new byte[4096], 4096);
            merging.receive(received);
            assertEquals(payload.length, received.getLength());
            assertArrayEquals(
                payload,
                Arrays.copyOf(received.getData(), received.getLength()));
        }
        finally
        {
            closeQuietly(merging);
            closeQuietly(underlying);
            closeQuietly(peer);
        }
    }
}
