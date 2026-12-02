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

import java.beans.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

import org.ice4j.*;
import org.junit.jupiter.api.*;

/**
 * Tests the valid list and nomination with two candidate pairs of one component which have the same priority, as
 * happens when the remote agent gave two of its candidates the same priority: the valid list has to hold both pairs,
 * and the controlling agent has to nominate only one of them, including when the pair validated second is nominated
 * first.
 * <p>
 * No connectivity checks run. The tests call the methods which the connectivity checks and the nominator call.
 */
public class EqualPriorityPairsTest
{
    private Agent agent;
    private IceMediaStream stream;
    private Component component;
    private HostCandidate localCandidate;

    /** The priority which the remote agent gave to its candidates. */
    private static final long REMOTE_PRIORITY = 2130706431L;

    /** How many times {@link #testNominatesOnlyOnePairWhenTwoThreadsNominate()} nominates two pairs. */
    private static final int CONCURRENT_ITERATIONS = 2000;

    /** One of two pairs of the local candidate with different remote candidates, which have the same priority. */
    private CandidatePair firstPair;

    /** The other pair with the priority of {@link #firstPair}. */
    private CandidatePair secondPair;

    /** The pairs for which a {@link IceMediaStream#PROPERTY_PAIR_NOMINATED} event was fired. */
    private final List<CandidatePair> nominatedEvents = new ArrayList<>();

    @BeforeEach
    public void setUp()
    {
        agent = new Agent("test", null);
        agent.setControlling(true);
        stream = agent.createMediaStream("stream");
        // Create the component directly on the stream rather than via Agent.createComponent(), which would harvest
        // candidates on the real network interfaces.
        component = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);

        localCandidate = addHostCandidate(component, "192.0.2.1");

        firstPair = createPair(localCandidate, "198.51.100.1", "1", REMOTE_PRIORITY);
        secondPair = createPair(localCandidate, "198.51.100.2", "2", REMOTE_PRIORITY);
        // The premise of the tests: two different pairs with the same priority and different foundations.
        assertNotEquals(secondPair, firstPair);
        assertEquals(secondPair.getPriority(), firstPair.getPriority());
        assertNotEquals(secondPair.getFoundation(), firstPair.getFoundation());

        stream.addPairChangeListener(event ->
        {
            if (IceMediaStream.PROPERTY_PAIR_NOMINATED.equals(event.getPropertyName()))
            {
                nominatedEvents.add((CandidatePair) event.getSource());
            }
        });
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
    public void testValidListHoldsPairsWithEqualPriority()
    {
        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);

        assertTrue(firstPair.isValid());
        assertTrue(secondPair.isValid());
        assertTrue(stream.validListContainsFoundation(firstPair.getFoundation()));
        assertTrue(
            stream.validListContainsFoundation(secondPair.getFoundation()),
            "The pair validated second is missing from the valid list.");
        // Of pairs with the same priority, the one validated first is preferred.
        assertSame(firstPair, stream.getValidPair(component));
    }

    @Test
    public void testValidListHoldsAPairOnlyOnce()
    {
        stream.addToValidList(secondPair);
        stream.addToValidList(secondPair);
        // An equal pair, i.e. one with the same candidates.
        stream.addToValidList(new CandidatePair(secondPair.getLocalCandidate(), secondPair.getRemoteCandidate()));

        assertEquals(1, stream.getValidPairCount());
    }

    @Test
    public void testGetValidPairReturnsTheHighestPriorityPairOfTheComponent()
    {
        CandidatePair lowPriorityPair = createPair(localCandidate, "198.51.100.3", "3", REMOTE_PRIORITY - 512);
        assertTrue(lowPriorityPair.getPriority() < firstPair.getPriority());

        Component otherComponent = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
        CandidatePair otherComponentPair = createPairForOtherComponent(otherComponent);

        assertNull(stream.getValidPair(component));

        stream.addToValidList(lowPriorityPair);
        assertSame(lowPriorityPair, stream.getValidPair(component));
        assertNull(stream.getValidPair(otherComponent));

        stream.addToValidList(otherComponentPair);
        stream.addToValidList(secondPair);
        stream.addToValidList(firstPair);

        assertSame(secondPair, stream.getValidPair(component));
        assertSame(otherComponentPair, stream.getValidPair(otherComponent));
    }

    /**
     * The pair which was validated second is nominated first. That happens when the responses of the two connectivity
     * checks are processed at the same time by two threads.
     */
    @Test
    public void testNominatesOnlyOnePair()
    {
        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);

        agent.nominate(secondPair);
        agent.nominate(firstPair);

        assertOnlySecondPairNominated();
    }

    /** As {@link #testNominatesOnlyOnePair()}, with the nominator handling the events of the validated pairs. */
    @Test
    public void testNominatorNominatesOnlyOnePair()
    {
        assertNominatorNominatesOnlyOnePair(NominationStrategy.NOMINATE_FIRST_VALID);
    }

    /**
     * As {@link #testNominatorNominatesOnlyOnePair()}, with NOMINATE_FIRST_HOST_OR_REFLEXIVE_VALID, which also
     * nominates a pair that is not relayed as soon as it is validated.
     */
    @Test
    public void testNominatorWithFirstHostOrReflexiveStrategyNominatesOnlyOnePair()
    {
        assertNominatorNominatesOnlyOnePair(NominationStrategy.NOMINATE_FIRST_HOST_OR_REFLEXIVE_VALID);
    }

    private void assertNominatorNominatesOnlyOnePair(NominationStrategy strategy)
    {
        DefaultNominator nominator = new DefaultNominator(agent);
        nominator.setStrategy(strategy);

        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);

        nominator.propertyChange(
            new PropertyChangeEvent(secondPair, IceMediaStream.PROPERTY_PAIR_VALIDATED, false, true));
        nominator.propertyChange(
            new PropertyChangeEvent(firstPair, IceMediaStream.PROPERTY_PAIR_VALIDATED, false, true));

        assertOnlySecondPairNominated();
    }

    /**
     * Two threads nominate the two pairs at the same time, as the nominator does when the responses of two
     * connectivity checks are processed together. Only one of the nominations may take effect.
     */
    @Test
    @Timeout(120)
    public void testNominatesOnlyOnePairWhenTwoThreadsNominate()
        throws Exception
    {
        ExecutorService executor = Executors.newFixedThreadPool(2);

        try
        {
            for (int i = 0; i < CONCURRENT_ITERATIONS; i++)
            {
                IceMediaStream iterationStream = agent.createMediaStream("stream" + i);
                HostCandidate local = addHostCandidate(
                    iterationStream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false),
                    "192.0.2.1");
                CandidatePair pairA = createPair(local, "198.51.100.1", "1", REMOTE_PRIORITY);
                CandidatePair pairB = createPair(local, "198.51.100.2", "2", REMOTE_PRIORITY);
                iterationStream.addToValidList(pairA);
                iterationStream.addToValidList(pairB);

                // The threads spin until both are running, so that they call nominate() as close together as
                // possible.
                CountDownLatch ready = new CountDownLatch(2);
                AtomicBoolean go = new AtomicBoolean();
                List<Future<Void>> nominations = new ArrayList<>();
                for (CandidatePair pair : Arrays.asList(pairA, pairB))
                {
                    nominations.add(executor.submit(() ->
                    {
                        ready.countDown();
                        while (!go.get())
                        {
                            Thread.onSpinWait();
                        }
                        agent.nominate(pair);
                        return null;
                    }));
                }
                assertTrue(ready.await(10, TimeUnit.SECONDS));
                go.set(true);
                for (Future<Void> nomination : nominations)
                {
                    nomination.get(10, TimeUnit.SECONDS);
                }

                assertTrue(
                    pairA.isNominated() != pairB.isNominated(),
                    "Iteration " + i + ": nominated " + pairA.isNominated() + " and " + pairB.isNominated());
                assertEquals(2, iterationStream.getValidPairCount());
                CheckList checkList = iterationStream.getCheckList();
                assertNotNull(checkList.popTriggeredCheck());
                assertNull(checkList.popTriggeredCheck(), "Iteration " + i + ": a second triggered check.");

                agent.removeStream(iterationStream);
            }
        }
        finally
        {
            executor.shutdownNow();
        }
    }

    /** A pair does not have to be in the valid list for its nomination to count. */
    @Test
    public void testNominatesOnlyOnePairWhenTheNominatedPairIsNotValid()
    {
        agent.nominate(secondPair);

        stream.addToValidList(firstPair);
        agent.nominate(firstPair);

        assertOnlySecondPairNominated();
    }

    @Test
    public void testNominatingTheSamePairTwiceNominatesItOnce()
    {
        stream.addToValidList(secondPair);

        agent.nominate(secondPair);
        agent.nominate(secondPair);

        assertOnlySecondPairNominated();
    }

    /**
     * A pair nominated by the remote agent while this agent was the controlled one counts as well, if this agent
     * becomes the controlling one afterwards.
     */
    @Test
    public void testDoesNotNominateAfterANominationByTheRemoteAgent()
    {
        agent.setControlling(false);
        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);
        agent.nominationConfirmed(secondPair);
        assertSame(secondPair, component.getNominatedPair());

        agent.setControlling(true);
        agent.nominate(firstPair);

        assertFalse(firstPair.isNominated());
        assertSame(secondPair, component.getNominatedPair());
    }

    /**
     * The controlled agent keeps the first pair whose nomination was confirmed, when the remote agent nominates a
     * second one.
     */
    @Test
    public void testFirstNominatedPairIsKeptByTheControlledAgent()
    {
        agent.setControlling(false);
        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);

        agent.nominationConfirmed(secondPair);
        agent.nominationConfirmed(firstPair);

        assertSame(secondPair, component.getNominatedPair());
    }

    /**
     * The controlling agent keeps the pair which it nominated when the nomination is confirmed for another pair, and
     * still does not nominate another pair. The valid pair of the nominating check can be a pair other than the
     * nominated one; it is modelled here by a pair with another remote candidate.
     */
    @Test
    public void testNominatedPairIsKeptWhenTheNominationIsConfirmed()
    {
        CandidatePair validPair = createPair(localCandidate, "198.51.100.3", "3", REMOTE_PRIORITY);
        stream.addToValidList(firstPair);
        stream.addToValidList(secondPair);

        agent.nominate(secondPair);
        agent.nominationConfirmed(validPair);
        agent.nominate(firstPair);

        assertSame(secondPair, component.getNominatedPair());
        assertFalse(firstPair.isNominated());
    }

    @Test
    public void testNominatedPairIsPerComponent()
    {
        Component otherComponent = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
        CandidatePair otherComponentPair = createPairForOtherComponent(otherComponent);

        assertNull(component.getNominatedPair());
        assertNull(otherComponent.getNominatedPair());

        agent.nominate(secondPair);
        assertSame(secondPair, component.getNominatedPair());
        assertNull(otherComponent.getNominatedPair());

        agent.nominate(otherComponentPair);
        assertTrue(otherComponentPair.isNominated());
        assertSame(otherComponentPair, otherComponent.getNominatedPair());
        assertSame(secondPair, component.getNominatedPair());
    }

    /**
     * Asserts that the second pair is the only one which was nominated: by its flag, by the events fired, by the
     * component, and by the triggered checks (which is what sends USE-CANDIDATE).
     */
    private void assertOnlySecondPairNominated()
    {
        assertTrue(secondPair.isNominated());
        assertFalse(firstPair.isNominated(), "A second pair of the component was nominated.");
        assertEquals(Collections.singletonList(secondPair), nominatedEvents);
        assertSame(secondPair, component.getNominatedPair());

        CheckList checkList = stream.getCheckList();
        assertSame(secondPair, checkList.popTriggeredCheck());
        assertNull(checkList.popTriggeredCheck(), "A triggered check was scheduled for a second pair.");
    }

    private static HostCandidate addHostCandidate(Component component, String address)
    {
        HostCandidate candidate = new HostCandidate(new TransportAddress(address, 10000, Transport.UDP), component);
        assertTrue(component.addLocalCandidate(candidate));
        return candidate;
    }

    /** Creates a pair of a new local and a new remote host candidate of {@code otherComponent}. */
    private static CandidatePair createPairForOtherComponent(Component otherComponent)
    {
        return createPair(addHostCandidate(otherComponent, "192.0.2.1"), "198.51.100.1", "1", REMOTE_PRIORITY);
    }

    /**
     * Creates a pair of {@code localCandidate} and a new remote host candidate with the given address, of the same
     * component.
     */
    private static CandidatePair createPair(
        LocalCandidate localCandidate,
        String remoteAddress,
        String remoteFoundation,
        long remotePriority)
    {
        RemoteCandidate remoteCandidate = new RemoteCandidate(
            new TransportAddress(remoteAddress, 20000, Transport.UDP),
            localCandidate.getParentComponent(),
            CandidateType.HOST_CANDIDATE,
            remoteFoundation,
            remotePriority,
            null);
        return new CandidatePair(localCandidate, remoteCandidate);
    }
}
