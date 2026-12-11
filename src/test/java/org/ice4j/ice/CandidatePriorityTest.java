/*
 * ice4j, the OpenSource Java Solution for NAT and Firewall Traversal.
 *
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
package org.ice4j.ice;

import static org.junit.jupiter.api.Assertions.*;

import java.util.*;
import java.util.concurrent.*;

import org.ice4j.*;
import org.junit.jupiter.api.*;

/**
 * Tests the priorities, and in particular the local preferences, which local candidates get when they are added to a
 * component: the candidates of a component have different priorities, and a candidate keeps its priority.
 */
public class CandidatePriorityTest
{
    private static final String IPV4_A = "192.0.2.1";
    private static final String IPV4_B = "192.0.2.2";
    private static final String IPV4_C = "192.0.2.3";
    private static final String IPV6_A = "2001:db8::1";
    private static final String IPV6_B = "2001:db8::2";
    private static final String IPV6_LINK_LOCAL_A = "fe80::1";
    private static final String IPV6_LINK_LOCAL_B = "fe80::2";

    private Agent agent;
    private IceMediaStream stream;
    private Component component;

    @BeforeEach
    public void setUp()
    {
        agent = new Agent("test", null);
        stream = agent.createMediaStream("stream");
        // Create the component directly on the stream rather than via Agent.createComponent(), which would harvest
        // candidates on the real network interfaces.
        component = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
    }

    @AfterEach
    public void tearDown()
    {
        if (agent != null)
        {
            agent.free();
        }
    }

    @Test
    public void testPriorityFormula()
    {
        HostCandidate host = addHost(IPV6_A);
        ServerReflexiveCandidate serverReflexive = addServerReflexive("2001:db8:1::1", host);

        // The most preferred host candidate has the highest priority there is for a candidate of component 1.
        assertEquals(65535, localPreference(host));
        assertEquals((126L << 24) + (65535L << 8) + 255, host.getPriority());

        assertEquals(65535, localPreference(serverReflexive));
        assertEquals((100L << 24) + (65535L << 8) + 255, serverReflexive.getPriority());
    }

    /** The two host candidates of a dual-stack host have different priorities, and the IPv6 one is preferred. */
    @Test
    public void testDualStackHostCandidatesHaveDifferentPriorities()
    {
        HostCandidate ipv6 = addHost(IPV6_A);
        HostCandidate ipv4 = addHost(IPV4_A);

        assertNotEquals(ipv4.getPriority(), ipv6.getPriority());
        assertTrue(ipv6.getPriority() > ipv4.getPriority(), "IPv6 is preferred.");
    }

    /** The first address of each kind gets the same preference whichever order the kinds are found in. */
    @Test
    public void testFirstCandidateOfEachKindOfAddress()
    {
        HostCandidate ipv4 = addHost(IPV4_A);
        HostCandidate ipv6LinkLocal = addHost(IPV6_LINK_LOCAL_A);
        HostCandidate ipv6 = addHost(IPV6_A);

        assertEquals(65535, localPreference(ipv6));
        assertEquals(65534, localPreference(ipv6LinkLocal));
        assertEquals(65533, localPreference(ipv4));
    }

    /**
     * With several addresses of each kind, the candidates alternate between the kinds (IPv6, IPv6 link local, IPv4,
     * IPv6, ...) for as long as each kind has addresses left, rather than all the candidates of one address family
     * coming before those of the other.
     */
    @Test
    public void testAddressFamiliesAreInterleaved()
    {
        HostCandidate ipv4A = addHost(IPV4_A);
        HostCandidate ipv4B = addHost(IPV4_B);
        HostCandidate ipv4C = addHost(IPV4_C);
        HostCandidate ipv6A = addHost(IPV6_A);
        HostCandidate ipv6B = addHost(IPV6_B);
        HostCandidate ipv6LinkLocalA = addHost(IPV6_LINK_LOCAL_A);
        HostCandidate ipv6LinkLocalB = addHost(IPV6_LINK_LOCAL_B);

        assertEquals(
            Arrays.asList(ipv6A, ipv6LinkLocalA, ipv4A, ipv6B, ipv6LinkLocalB, ipv4B, ipv4C),
            component.getLocalCandidates(),
            "The candidates of the component, which are in the order of their priorities.");
        assertEquals(65535, localPreference(ipv6A));
        assertEquals(65534, localPreference(ipv6LinkLocalA));
        assertEquals(65533, localPreference(ipv4A));
        assertEquals(65532, localPreference(ipv6B));
        assertEquals(65531, localPreference(ipv6LinkLocalB));
        assertEquals(65530, localPreference(ipv4B));
        assertEquals(65527, localPreference(ipv4C));
    }

    /** Candidates of different types are numbered separately: their type preferences make the priorities differ. */
    @Test
    public void testLocalPreferenceIsPerType()
    {
        HostCandidate hostA = addHost(IPV4_A);
        HostCandidate hostB = addHost(IPV4_B);
        ServerReflexiveCandidate serverReflexiveA = addServerReflexive("203.0.113.1", hostA);
        ServerReflexiveCandidate serverReflexiveB = addServerReflexive("203.0.113.2", hostA);
        ServerReflexiveCandidate serverReflexiveC = addServerReflexive("203.0.113.3", hostB);

        assertEquals(65533, localPreference(hostA));
        assertEquals(65530, localPreference(hostB));
        assertEquals(65533, localPreference(serverReflexiveA));
        assertEquals(65530, localPreference(serverReflexiveB));
        assertEquals(65527, localPreference(serverReflexiveC));
    }

    /**
     * A UDP and a TCP host candidate with the same address, and the server reflexive candidates for the address they
     * are mapped to: the candidates of each type have different priorities, and UDP is preferred.
     */
    @Test
    public void testTcpCandidatesHaveLowerPrioritiesThanUdpCandidates()
    {
        HostCandidate udpHost = addHost(IPV4_A);
        TcpHostCandidate tcpHost = addTcpHost(IPV4_A, CandidateTcpType.PASSIVE);
        ServerReflexiveCandidate udpServerReflexive = addServerReflexive("203.0.113.1", udpHost);
        ServerReflexiveCandidate tcpServerReflexive
            = addServerReflexive("203.0.113.1", tcpHost, CandidateTcpType.PASSIVE);

        assertTrue(udpHost.getPriority() > tcpHost.getPriority());
        assertTrue(udpServerReflexive.getPriority() > tcpServerReflexive.getPriority());
        // The candidate type still matters more than the transport.
        assertTrue(tcpHost.getPriority() > udpServerReflexive.getPriority());
    }

    /** The local preference of a TCP candidate is (2^13) * direction-pref + other-pref (RFC 6544, section 4.2). */
    @Test
    public void testTcpDirectionPreference()
    {
        TcpHostCandidate active = addTcpHost(IPV4_A, CandidateTcpType.ACTIVE);
        TcpHostCandidate passive = addTcpHost(IPV4_B, CandidateTcpType.PASSIVE);
        TcpHostCandidate simultaneousOpen = addTcpHost(IPV4_C, CandidateTcpType.SO);
        TcpHostCandidate secondPassive = addTcpHost("192.0.2.4", CandidateTcpType.PASSIVE);
        TcpHostCandidate ipv6Passive = addTcpHost(IPV6_A, CandidateTcpType.PASSIVE);

        assertEquals((6 << 13) + 8191 - 2, localPreference(active));
        assertEquals((4 << 13) + 8191 - 2, localPreference(passive));
        assertEquals((2 << 13) + 8191 - 2, localPreference(simultaneousOpen));
        assertEquals((4 << 13) + 8191 - 5, localPreference(secondPassive));
        assertEquals((4 << 13) + 8191, localPreference(ipv6Passive));
    }

    /**
     * For server reflexive candidates the direction preferences are different, a TCP candidate with no TCP type is
     * treated as a passive one, and "ssltcp" candidates are TCP candidates.
     */
    @Test
    public void testTcpDirectionPreferenceOfOtherCandidates()
    {
        TcpHostCandidate noTcpType
            = new TcpHostCandidate(new TransportAddress(IPV4_A, 10000, Transport.TCP), component);
        assertTrue(component.addLocalCandidate(noTcpType));
        TcpHostCandidate sslTcp
            = new TcpHostCandidate(new TransportAddress(IPV4_B, 10000, Transport.SSLTCP), component);
        sslTcp.setTcpType(CandidateTcpType.ACTIVE);
        assertTrue(component.addLocalCandidate(sslTcp));
        ServerReflexiveCandidate active = addServerReflexive("203.0.113.1", noTcpType, CandidateTcpType.ACTIVE);
        ServerReflexiveCandidate passive = addServerReflexive("203.0.113.2", noTcpType, CandidateTcpType.PASSIVE);
        ServerReflexiveCandidate simultaneousOpen
            = addServerReflexive("203.0.113.3", noTcpType, CandidateTcpType.SO);

        assertEquals((4 << 13) + 8191 - 2, localPreference(noTcpType));
        assertEquals((6 << 13) + 8191 - 2, localPreference(sslTcp));
        assertEquals((4 << 13) + 8191 - 2, localPreference(active));
        assertEquals((2 << 13) + 8191 - 2, localPreference(passive));
        assertEquals((6 << 13) + 8191 - 2, localPreference(simultaneousOpen));
    }

    /** Candidates of virtual interfaces come after all the other candidates of their type. */
    @Test
    public void testVirtualCandidatesHaveTheLowestPriorities()
    {
        HostCandidate virtualA = createHost(IPV6_A);
        virtualA.setVirtual(true);
        component.addLocalCandidate(virtualA);
        HostCandidate virtualB = createHost(IPV4_A);
        virtualB.setVirtual(true);
        component.addLocalCandidate(virtualB);
        HostCandidate udpHost = addHost(IPV4_B);
        TcpHostCandidate tcpHost = addTcpHost(IPV4_B, CandidateTcpType.SO);

        assertEquals(8191, localPreference(virtualA));
        assertEquals(8189, localPreference(virtualB));
        assertEquals(65533, localPreference(udpHost));
        assertTrue(localPreference(tcpHost) > localPreference(virtualA));
    }

    @Test
    public void testPrioritiesAreUnique()
    {
        Component otherComponent = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
        List<LocalCandidate> candidates = new ArrayList<>();

        for (Component c : Arrays.asList(component, otherComponent))
        {
            int port = 10000;
            for (String address
                : Arrays.asList(IPV4_A, IPV6_LINK_LOCAL_A, IPV4_B, IPV6_A, IPV6_B, IPV4_C, IPV6_LINK_LOCAL_B))
            {
                HostCandidate udpHost = createHost(c, address, port, Transport.UDP);
                c.addLocalCandidate(udpHost);
                candidates.add(udpHost);

                TcpHostCandidate tcpHost
                    = new TcpHostCandidate(new TransportAddress(address, port, Transport.TCP), c);
                tcpHost.setTcpType(CandidateTcpType.PASSIVE);
                c.addLocalCandidate(tcpHost);
                candidates.add(tcpHost);

                HostCandidate virtualHost = createHost(c, address, port + 1, Transport.UDP);
                virtualHost.setVirtual(true);
                c.addLocalCandidate(virtualHost);
                candidates.add(virtualHost);

                for (HostCandidate base : Arrays.asList(udpHost, tcpHost))
                {
                    ServerReflexiveCandidate serverReflexive = new ServerReflexiveCandidate(
                        new TransportAddress(address.replace("192.0.2.", "203.0.113."), port + 2, base.getTransport()),
                        base,
                        null,
                        CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE);
                    c.addLocalCandidate(serverReflexive);
                    candidates.add(serverReflexive);
                }
                port += 10;
            }
        }

        assertEquals(70, candidates.size());
        assertEquals(35, component.getLocalCandidateCount());
        assertEquals(35, otherComponent.getLocalCandidateCount());

        Map<Long, LocalCandidate> byPriority = new HashMap<>();
        for (LocalCandidate candidate : candidates)
        {
            LocalCandidate samePriority = byPriority.put(candidate.getPriority(), candidate);
            assertNull(samePriority, () -> "Two candidates have the same priority: " + samePriority + ", " + candidate);
            assertTrue(candidate.getPriority() > 0 && candidate.getPriority() < (1L << 31), candidate::toString);
        }
    }

    /**
     * A candidate may have been sent to the remote agent by the time the next one is found, and its priority is used
     * in the connectivity checks, so it has to stay the same.
     */
    @Test
    @SuppressWarnings("deprecation") // Component.prioritizeCandidates()
    public void testPriorityDoesNotChangeWhenCandidatesAreAdded()
    {
        HostCandidate first = addHost(IPV4_A);
        long priority = first.getPriority();
        long peerReflexivePriority = first.computePriorityForType(CandidateType.PEER_REFLEXIVE_CANDIDATE);
        assertEquals((110L << 24) + (localPreference(first) << 8) + 255, peerReflexivePriority);

        addHost(IPV6_A);
        addHost(IPV4_B);
        addHost(IPV6_LINK_LOCAL_A);
        addServerReflexive("203.0.113.1", first);

        assertEquals(priority, first.getPriority());
        assertEquals(priority, first.computePriority());
        assertEquals(peerReflexivePriority, first.computePriorityForType(CandidateType.PEER_REFLEXIVE_CANDIDATE));

        component.prioritizeCandidates();
        assertEquals(priority, first.getPriority());
        assertEquals(first, component.findLocalCandidate(first.getTransportAddress()));
    }

    /**
     * A priority which is computed before the candidate is added to its component is provisional: the candidate is
     * assigned its local preference when it is added, and does not take one which another candidate got meanwhile.
     */
    @Test
    public void testPriorityComputedBeforeTheCandidateIsAdded()
    {
        HostCandidate early = createHost(IPV4_A);
        long provisionalPriority = early.computePriority();
        HostCandidate other = addHost(IPV4_B);
        assertTrue(component.addLocalCandidate(early));

        assertEquals(other.getPriority(), provisionalPriority);
        assertEquals(65533, localPreference(other));
        assertEquals(65530, localPreference(early));
    }

    /** Harvesters add candidates from several threads. */
    @Test
    @Timeout(120)
    public void testCandidatesAddedConcurrentlyHaveDifferentPriorities()
        throws Exception
    {
        final int threads = 4;
        final int candidatesPerThread = 25;
        ExecutorService executor = Executors.newFixedThreadPool(threads);

        try
        {
            for (int round = 0; round < 20; round++)
            {
                Component roundComponent = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
                CyclicBarrier start = new CyclicBarrier(threads);
                List<Future<Void>> adders = new ArrayList<>();
                for (int thread = 0; thread < threads; thread++)
                {
                    int firstPort = 20000 + thread * 100;
                    adders.add(executor.submit(() ->
                    {
                        start.await(10, TimeUnit.SECONDS);
                        for (int i = 0; i < candidatesPerThread; i++)
                        {
                            roundComponent.addLocalCandidate(
                                createHost(roundComponent, IPV4_A, firstPort + i, Transport.UDP));
                        }
                        return null;
                    }));
                }
                for (Future<Void> adder : adders)
                {
                    adder.get(30, TimeUnit.SECONDS);
                }

                assertEquals(threads * candidatesPerThread, roundComponent.getLocalCandidateCount());
                Set<Long> priorities = new HashSet<>();
                for (LocalCandidate candidate : roundComponent.getLocalCandidates())
                {
                    assertTrue(
                        priorities.add(candidate.getPriority()),
                        "Round " + round + ": two candidates have the priority of " + candidate);
                }
            }
        }
        finally
        {
            executor.shutdownNow();
        }
    }

    /**
     * A local peer reflexive candidate has the priority which was sent in the PRIORITY attribute of the connectivity
     * check which discovered it (RFC 8445, section 7.2.5.3.1), i.e. the one computed from its base. So do all the
     * peer reflexive candidates with that base.
     */
    @Test
    public void testPeerReflexiveCandidateHasThePriorityOfTheCheck()
    {
        addHost(IPV6_A);
        addHost(IPV4_A);
        // The second IPv4 host candidate, so that its local preference is not the one which the first peer reflexive
        // candidate would get if it were numbered like the candidates of other types.
        HostCandidate base = addHost(IPV4_B);
        assertEquals(65530, localPreference(base));
        long priorityAttribute = base.computePriorityForType(CandidateType.PEER_REFLEXIVE_CANDIDATE);

        PeerReflexiveCandidate peerReflexive = new PeerReflexiveCandidate(
            new TransportAddress("203.0.113.1", 30000, Transport.UDP),
            component,
            base,
            priorityAttribute);
        assertTrue(component.addLocalCandidate(peerReflexive));

        assertEquals(priorityAttribute, peerReflexive.getPriority());
        assertEquals(localPreference(base), localPreference(peerReflexive));
        // The priority for a check sent from the peer reflexive candidate itself.
        assertEquals(
            priorityAttribute,
            peerReflexive.computePriorityForType(CandidateType.PEER_REFLEXIVE_CANDIDATE));

        PeerReflexiveCandidate sameBase = new PeerReflexiveCandidate(
            new TransportAddress("203.0.113.2", 30000, Transport.UDP),
            component,
            base,
            priorityAttribute);
        assertTrue(component.addLocalCandidate(sameBase));
        assertEquals(priorityAttribute, sameBase.getPriority());
    }

    /** A candidate which is not added, because the component has an equivalent one, does not take up a preference. */
    @Test
    public void testRedundantCandidate()
    {
        HostCandidate first = addHost(IPV4_A);
        assertFalse(
            component.addLocalCandidate(createHost(IPV4_A)),
            "A host candidate with the address of an existing one is redundant.");
        HostCandidate second = addHost(IPV4_B);
        assertFalse(component.addLocalCandidate(createHost(IPV4_B)));
        assertFalse(component.addLocalCandidate(createHost(IPV4_A)));

        ServerReflexiveCandidate serverReflexive = addServerReflexive("203.0.113.1", first);
        assertFalse(
            component.addLocalCandidate(new ServerReflexiveCandidate(
                serverReflexive.getTransportAddress(),
                first,
                null,
                CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE)));
        // The same address with another base is not redundant.
        ServerReflexiveCandidate otherBase = new ServerReflexiveCandidate(
            serverReflexive.getTransportAddress(),
            second,
            null,
            CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE);
        assertTrue(component.addLocalCandidate(otherBase));

        // A candidate whose base is not in the component, but stands for a candidate which is.
        HostCandidate copyOfFirst = createHost(IPV4_A);
        assertFalse(
            component.addLocalCandidate(new ServerReflexiveCandidate(
                serverReflexive.getTransportAddress(),
                copyOfFirst,
                null,
                CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE)),
            "A candidate with the address of an existing one, and an equivalent base, is redundant.");

        assertEquals(4, component.getLocalCandidateCount());
        assertEquals(65533, localPreference(first));
        assertEquals(65530, localPreference(second));
        assertEquals(65533, localPreference(serverReflexive));
        assertEquals(65530, localPreference(otherBase));
    }

    /** The local preference part of the priority of {@code candidate}. */
    private static long localPreference(Candidate<?> candidate)
    {
        return (candidate.getPriority() >> 8) & 0xFFFF;
    }

    private HostCandidate createHost(String address)
    {
        return createHost(component, address, 10000, Transport.UDP);
    }

    private static HostCandidate createHost(Component component, String address, int port, Transport transport)
    {
        return new HostCandidate(new TransportAddress(address, port, transport), component);
    }

    private HostCandidate addHost(String address)
    {
        HostCandidate candidate = createHost(address);
        assertTrue(component.addLocalCandidate(candidate));
        return candidate;
    }

    private TcpHostCandidate addTcpHost(String address, CandidateTcpType tcpType)
    {
        TcpHostCandidate candidate
            = new TcpHostCandidate(new TransportAddress(address, 10000, Transport.TCP), component);
        candidate.setTcpType(tcpType);
        assertTrue(component.addLocalCandidate(candidate));
        return candidate;
    }

    private ServerReflexiveCandidate addServerReflexive(String address, HostCandidate base)
    {
        return addServerReflexive(address, base, null);
    }

    private ServerReflexiveCandidate addServerReflexive(String address, HostCandidate base, CandidateTcpType tcpType)
    {
        ServerReflexiveCandidate candidate = new ServerReflexiveCandidate(
            new TransportAddress(address, 20000, base.getTransport()),
            base,
            null,
            CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE);
        if (tcpType != null)
        {
            candidate.setTcpType(tcpType);
        }
        assertTrue(component.addLocalCandidate(candidate));
        return candidate;
    }
}
