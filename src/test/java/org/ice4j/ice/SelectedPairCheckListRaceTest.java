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

import java.lang.reflect.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

import org.ice4j.*;
import org.ice4j.attribute.*;
import org.ice4j.message.*;
import org.ice4j.stack.*;
import org.junit.jupiter.api.*;

/**
 * Tests that the selected pair stays in the check list when the remote agent sends a connectivity check on it at the
 * same time as its success response to the check which nominates it.
 * <p>
 * A controlled ice4j agent which does consent freshness does exactly this. It selects the pair when it receives the
 * check with USE-CANDIDATE. If this completes its checks, it sends its first consent check on the selected pair with
 * no delay. The response and the check then arrive at the controlling agent together, and two threads process them.
 * <p>
 * The tests set the state of the agent and stop its connectivity check client by reflection, because the agent has
 * no other way to reach these states without real sockets.
 */
public class SelectedPairCheckListRaceTest
{
    private static final long TIMEOUT_SECONDS = 10;

    private Agent agent;
    private IceMediaStream stream;
    private Component component;
    private ScheduledExecutorService scheduler;
    private ExecutorService executor;
    private ExecutorService requestThread;
    private ConnectivityCheckClient client;
    private BlockingStunStack stunStack;

    private CandidatePair pair;
    private TransportAddress localAddress;
    private TransportAddress remoteAddress;
    /** The address which the remote agent sees as the source of the checks. */
    private TransportAddress mappedAddress;
    private HostCandidate host;
    private RemoteCandidate remote;
    private TransactionID checkTransaction;

    @BeforeEach
    public void setUp()
        throws Exception
    {
        agent = new Agent("test", null);
        agent.setControlling(true);
        stunStack = new BlockingStunStack();
        agent.setStunStack(stunStack);
        stream = agent.createMediaStream("stream");
        // Create the component directly on the stream rather than via Agent.createComponent(), which would harvest
        // candidates on the real network interfaces.
        component = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
        scheduler = Executors.newSingleThreadScheduledExecutor();
        executor = Executors.newSingleThreadExecutor();
        requestThread = Executors.newSingleThreadExecutor();
        client = new ConnectivityCheckClient(agent, scheduler, executor);

        localAddress = new TransportAddress("192.0.2.1", 10000, Transport.UDP);
        remoteAddress = new TransportAddress("198.51.100.1", 20000, Transport.UDP);
        mappedAddress = localAddress;
        host = new HostCandidate(localAddress, component);
        assertTrue(component.addLocalCandidate(host));
        remote = createRemoteCandidate(remoteAddress);
        pair = agent.createCandidatePair(host, remote);
        stream.addToCheckList(pair);

        // The agent is running its checks.
        setAgentState(IceProcessingState.RUNNING);
        assertSame(pair, agent.findCandidatePair(localAddress, remoteAddress));
    }

    @AfterEach
    public void tearDown()
    {
        stunStack.proceed.countDown();
        requestThread.shutdownNow();
        scheduler.shutdownNow();
        executor.shutdownNow();
        agent.free();
    }

    /**
     * The baseline, which does not have the race: without a check from the remote agent, the selected pair stays in
     * the check list.
     */
    @Test
    public void testSelectedPairStaysInTheCheckList()
        throws Exception
    {
        startNominatingCheck();

        client.processResponse(createSuccessResponseEvent());

        assertSame(pair, component.getSelectedPair());
        assertSame(pair, agent.findCandidatePair(localAddress, remoteAddress));
    }

    /**
     * The check from the remote agent finds the pair In-Progress, and sets it to Waiting after the response has set
     * it to Succeeded and before the agent selects it.
     */
    @Test
    public void testSelectedPairStaysInTheCheckListWhenACheckArrivesWithTheResponse()
        throws Exception
    {
        startNominatingCheck();

        processResponseWhileACheckArrives();

        assertSame(pair, component.getSelectedPair());
        assertTheTriggeredCheckQueueHasOnlyThePair();
        assertTheAgentAcceptsChecksOnThePair();
    }

    /**
     * The same for a controlled agent. Its own check on the pair is in progress when the check with USE-CANDIDATE
     * arrives from the remote agent, so the response to its own check confirms the nomination.
     */
    @Test
    public void testSelectedPairStaysInTheCheckListOfAControlledAgent()
        throws Exception
    {
        agent.setControlling(false);
        startCheck();

        processResponseWhileACheckArrives();

        assertSame(pair, component.getSelectedPair());
        assertTheTriggeredCheckQueueHasOnlyThePair();
        assertTheAgentAcceptsChecksOnThePair();
    }

    /**
     * The same, when the response to the check which nominates the pair has a mapped (server reflexive) address of
     * the agent. This is not the usual order: it needs the mapped address to appear or to change after the first
     * check on the pair. The valid pair, which the agent selects, then has the mapped candidate, and it is not in the
     * check list. The checks of the remote agent arrive on the host candidate, so the pair with the host candidate
     * must stay in the check list.
     */
    @Test
    public void testHostPairStaysInTheCheckListWhenTheSelectedPairHasAMappedCandidate()
        throws Exception
    {
        startNominatingCheck();
        mappedAddress = new TransportAddress("203.0.113.1", 10000, Transport.UDP);
        ServerReflexiveCandidate mapped = new ServerReflexiveCandidate(
            mappedAddress,
            host,
            new TransportAddress("203.0.113.2", 3478, Transport.UDP),
            CandidateExtendedType.STATICALLY_MAPPED_CANDIDATE);
        assertTrue(component.addLocalCandidate(mapped));

        processResponseWhileACheckArrives();

        CandidatePair selectedPair = component.getSelectedPair();
        assertNotNull(selectedPair);
        assertSame(mapped, selectedPair.getLocalCandidate());
        assertTheTriggeredCheckQueueHasOnlyThePair();
        assertTheAgentAcceptsChecksOnThePair();
    }

    /**
     * The agent still removes the other Waiting and Frozen pairs of the component from the check list and from the
     * triggered check queue. This includes a pair which has the remote address of the selected pair and another
     * local socket.
     */
    @Test
    public void testOtherPairsOfTheComponentAreRemoved()
        throws Exception
    {
        TransportAddress otherRemoteAddress = new TransportAddress("198.51.100.2", 20000, Transport.UDP);
        TransportAddress frozenRemoteAddress = new TransportAddress("198.51.100.3", 20000, Transport.UDP);
        TransportAddress otherLocalAddress = new TransportAddress("192.0.2.2", 10000, Transport.UDP);
        HostCandidate otherHost = new HostCandidate(otherLocalAddress, component);
        assertTrue(component.addLocalCandidate(otherHost));

        CandidatePair waitingPair = agent.createCandidatePair(host, createRemoteCandidate(otherRemoteAddress));
        CandidatePair frozenPair = agent.createCandidatePair(host, createRemoteCandidate(frozenRemoteAddress));
        CandidatePair otherSocketPair = agent.createCandidatePair(otherHost, remote);
        stream.addToCheckList(waitingPair);
        stream.addToCheckList(frozenPair);
        stream.addToCheckList(otherSocketPair);

        startNominatingCheck();
        CheckList checkList = stream.getCheckList();
        checkList.scheduleTriggeredCheck(waitingPair);
        checkList.scheduleTriggeredCheck(otherSocketPair);
        assertEquals(CandidatePairState.WAITING, waitingPair.getState());
        assertEquals(CandidatePairState.FROZEN, frozenPair.getState());
        assertEquals(CandidatePairState.WAITING, otherSocketPair.getState());

        processResponseWhileACheckArrives();

        assertSame(pair, component.getSelectedPair());
        assertAll(
            () -> assertNull(
                agent.findCandidatePair(localAddress, otherRemoteAddress),
                "A Waiting pair of the component must be removed."),
            () -> assertNull(
                agent.findCandidatePair(localAddress, frozenRemoteAddress),
                "A Frozen pair of the component must be removed."),
            () -> assertNull(
                agent.findCandidatePair(otherLocalAddress, remoteAddress),
                "A pair with the remote address of the selected pair and another local socket must be removed."),
            () -> assertSame(
                pair,
                agent.findCandidatePair(localAddress, remoteAddress),
                "The selected pair must stay in the check list."),
            this::assertTheTriggeredCheckQueueHasOnlyThePair);
    }

    private RemoteCandidate createRemoteCandidate(TransportAddress address)
    {
        return new RemoteCandidate(address, component, CandidateType.HOST_CANDIDATE, "1", 1000, null);
    }

    /**
     * A controlling agent: the first check on the pair has succeeded, the agent has nominated the pair, and the check
     * which nominates it (with USE-CANDIDATE) is in progress.
     */
    private void startNominatingCheck()
    {
        pair.setStateSucceeded();
        stream.addToValidList(pair);
        agent.nominate(pair);
        assertTrue(pair.isNominated());
        assertSame(pair, stream.getCheckList().popTriggeredCheck());
        startCheck();
    }

    /** A check on the pair is in progress. */
    private void startCheck()
    {
        checkTransaction = TransactionID.createNewTransactionID();
        checkTransaction.setApplicationData(pair);
        pair.setStateInProgress(checkTransaction);
    }

    /**
     * Processes the success response to the check on the pair, and a check from the remote agent on the pair, in two
     * threads, in the order which makes the agent select the pair when it is Waiting.
     */
    private void processResponseWhileACheckArrives()
        throws Exception
    {
        // The thread which processes the check from the remote agent. It finds the pair In-Progress, and then it
        // waits in the cancellation of the transaction of the pair.
        Future<Boolean> request = requestThread.submit(this::receiveCheck);
        assertTrue(
            stunStack.inCancel.await(TIMEOUT_SECONDS, TimeUnit.SECONDS),
            "The check from the remote agent must cancel the transaction of the pair.");
        assertEquals(CandidatePairState.IN_PROGRESS, pair.getState());

        // This thread processes the response. It sets the pair to Succeeded, and then it confirms the nomination.
        // Agent.nominationConfirmed() first sets the nominated flag, which fires PROPERTY_PAIR_NOMINATED, and then it
        // updates the check list. The listener runs between these two steps: it lets the other thread continue, and
        // it waits for it. A failure in the listener is kept, and thrown below.
        Thread responseThread = Thread.currentThread();
        AtomicBoolean interleaved = new AtomicBoolean();
        AtomicReference<Throwable> listenerFailure = new AtomicReference<>();
        stream.addPairChangeListener(ev ->
        {
            if (IceMediaStream.PROPERTY_PAIR_NOMINATED.equals(ev.getPropertyName())
                && Thread.currentThread() == responseThread
                && interleaved.compareAndSet(false, true))
            {
                try
                {
                    assertEquals(CandidatePairState.SUCCEEDED, pair.getState());
                    assertNull(component.getSelectedPair());
                    stunStack.proceed.countDown();
                    assertTrue(request.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));
                    assertEquals(CandidatePairState.WAITING, pair.getState());
                }
                catch (Throwable t)
                {
                    listenerFailure.set(t);
                }
            }
        });
        client.processResponse(createSuccessResponseEvent());

        if (listenerFailure.get() != null)
        {
            fail("The check from the remote agent did not run between the two steps.", listenerFailure.get());
        }
        assertTrue(interleaved.get(), "The two threads must have run in the order which this test is about.");
        assertTheChecksHaveCompleted();
    }

    /**
     * The pair keeps the triggered check which the check from the remote agent has scheduled, and the queue has no
     * other pair.
     */
    private void assertTheTriggeredCheckQueueHasOnlyThePair()
    {
        CheckList checkList = stream.getCheckList();
        assertSame(pair, checkList.popTriggeredCheck(), "The triggered check for the pair must stay in the queue.");
        assertNull(checkList.popTriggeredCheck(), "The triggered check queue must have no other pair.");
    }

    private void assertTheAgentAcceptsChecksOnThePair()
    {
        assertAll(
            () -> assertSame(
                pair,
                agent.findCandidatePair(localAddress, remoteAddress),
                "The pair on which the checks of the remote agent arrive must stay in the check list."),
            () ->
            {
                // The checks end (as they do when the agent goes to the Terminated state). The remote agent sends
                // its next check on the selected pair, and it must get a success response.
                stopChecks();
                assertTrue(
                    receiveCheck(),
                    "The agent must accept a check on its selected pair after the checks have ended.");
                // The pair can stay Waiting after the checks have ended. It must not change the result of the checks.
                assertTheChecksHaveCompleted();
            });
    }

    /**
     * The check list is completed and the agent has a connection, although the selected pair is not Succeeded and
     * the check list has a pair with a check to do.
     */
    private void assertTheChecksHaveCompleted()
    {
        assertEquals(CheckListState.COMPLETED, stream.getCheckList().getState());
        assertTrue(agent.getState().isEstablished(), "The state of the agent is " + agent.getState());
    }

    /**
     * Processes a connectivity check from the remote agent on the pair. The check has USE-CANDIDATE when the remote
     * agent is the controlling agent. Returns whether the agent accepts the check.
     */
    private boolean receiveCheck()
    {
        return agent.incomingCheckReceived(remoteAddress, localAddress, 1000, "remote", null, !agent.isControlling());
    }

    /** Creates the success response to the check on the pair which is in progress. */
    private StunResponseEvent createSuccessResponseEvent()
        throws Exception
    {
        Request request = MessageFactory.createBindingRequest(1000);
        if (agent.isControlling())
        {
            request.putAttribute(AttributeFactory.createUseCandidateAttribute());
        }
        request.setTransactionID(checkTransaction.getBytes());
        Response response = MessageFactory.createBindingResponse(request, mappedAddress);
        response.setTransactionID(checkTransaction.getBytes());

        RawMessage rawMessage = RawMessage.build(new byte[0], 0, remoteAddress, localAddress);

        return new StunResponseEvent(stunStack, rawMessage, response, request, checkTransaction);
    }

    private void setAgentState(IceProcessingState state)
        throws Exception
    {
        Field field = Agent.class.getDeclaredField("state");
        field.setAccessible(true);
        field.set(agent, state);
    }

    /** Stops the connectivity check client of the agent, as the agent does when it terminates. */
    private void stopChecks()
        throws Exception
    {
        Field field = Agent.class.getDeclaredField("connCheckClient");
        field.setAccessible(true);
        ((ConnectivityCheckClient) field.get(agent)).stop();
    }

    /** A stack in which the first cancellation of a transaction waits until the test lets it continue. */
    private static class BlockingStunStack
        extends StunStack
    {
        final CountDownLatch inCancel = new CountDownLatch(1);
        final CountDownLatch proceed = new CountDownLatch(1);
        private final AtomicBoolean blocked = new AtomicBoolean();

        @Override
        public void cancelTransaction(TransactionID transactionID)
        {
            if (blocked.compareAndSet(false, true))
            {
                inCancel.countDown();
                try
                {
                    if (!proceed.await(TIMEOUT_SECONDS, TimeUnit.SECONDS))
                    {
                        throw new IllegalStateException("The test did not let the cancellation continue.");
                    }
                }
                catch (InterruptedException e)
                {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted in the cancellation.", e);
                }
            }
            super.cancelTransaction(transactionID);
        }
    }
}
