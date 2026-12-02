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

import java.util.concurrent.*;

import org.ice4j.*;
import org.ice4j.attribute.*;
import org.ice4j.message.*;
import org.ice4j.stack.*;
import org.junit.jupiter.api.*;

/**
 * Tests what happens when the connectivity check which nominates a pair fails: the controlling agent nominates only
 * one pair for a component, so the pair leaves the valid list and the check list fails (RFC 8445, section
 * 7.2.5.3.4). The failure of any other check only fails its pair.
 */
public class NominationFailureTest
{
    private Agent agent;
    private IceMediaStream stream;
    private Component component;
    private ScheduledExecutorService scheduler;
    private ExecutorService executor;
    private ConnectivityCheckClient client;

    /** A valid pair, and another valid pair of the same component. */
    private CandidatePair pair;
    private CandidatePair otherPair;

    @BeforeEach
    public void setUp()
    {
        agent = new Agent("test", null);
        agent.setControlling(true);
        stream = agent.createMediaStream("stream");
        // Create the component directly on the stream rather than via Agent.createComponent(), which would harvest
        // candidates on the real network interfaces.
        component = stream.createComponent(KeepAliveStrategy.SELECTED_ONLY, false);
        scheduler = Executors.newSingleThreadScheduledExecutor();
        executor = Executors.newSingleThreadExecutor();
        client = new ConnectivityCheckClient(agent, scheduler, executor);

        HostCandidate host = new HostCandidate(new TransportAddress("192.0.2.1", 10000, Transport.UDP), component);
        assertTrue(component.addLocalCandidate(host));
        pair = createPair(host, "198.51.100.1", "1");
        otherPair = createPair(host, "198.51.100.2", "2");
        stream.addToValidList(pair);
        stream.addToValidList(otherPair);
        assertEquals(CheckListState.RUNNING, stream.getCheckList().getState());
    }

    @AfterEach
    public void tearDown()
    {
        scheduler.shutdownNow();
        executor.shutdownNow();
        agent.free();
    }

    @Test
    public void testTimeoutOfTheNominatingCheckFailsTheCheckList()
        throws Exception
    {
        agent.nominate(pair);

        client.processTimeout(createTimeoutEvent(pair, true));

        assertEquals(CandidatePairState.FAILED, pair.getState());
        assertEquals(CheckListState.FAILED, stream.getCheckList().getState());
        assertEquals(IceProcessingState.FAILED, agent.getState());
        assertSame(otherPair, stream.getValidPair(component), "The pair must have left the valid list.");
        assertEquals(1, stream.getValidPairCount());
        // The other valid pair is not nominated in its place.
        agent.nominate(otherPair);
        assertFalse(otherPair.isNominated());
    }

    @Test
    public void testErrorResponseToTheNominatingCheckFailsTheCheckList()
        throws Exception
    {
        agent.nominate(pair);

        client.processResponse(createErrorResponseEvent(pair, true));

        assertEquals(CandidatePairState.FAILED, pair.getState());
        assertEquals(CheckListState.FAILED, stream.getCheckList().getState());
        assertEquals(1, stream.getValidPairCount());
    }

    /** The failure of a check which does not nominate fails only its pair. */
    @Test
    public void testTimeoutOfAnOrdinaryCheckDoesNotFailTheCheckList()
        throws Exception
    {
        client.processTimeout(createTimeoutEvent(pair, false));

        assertEquals(CandidatePairState.FAILED, pair.getState());
        assertEquals(CheckListState.RUNNING, stream.getCheckList().getState());
        assertEquals(2, stream.getValidPairCount());
    }

    /**
     * Once a pair has been selected, the checks for it still carry USE-CANDIDATE. When one of them fails, it is not
     * the nomination which has failed.
     */
    @Test
    public void testTimeoutAfterAPairWasSelectedDoesNotFailTheCheckList()
        throws Exception
    {
        agent.nominate(pair);
        component.setSelectedPair(pair);

        client.processTimeout(createTimeoutEvent(pair, true));

        assertEquals(CheckListState.RUNNING, stream.getCheckList().getState());
        assertEquals(2, stream.getValidPairCount());
    }

    /** Only the controlling agent nominates, so a controlled agent does not treat the failure as one of nomination. */
    @Test
    public void testControlledAgentDoesNotFailTheCheckList()
        throws Exception
    {
        agent.setControlling(false);

        client.processTimeout(createTimeoutEvent(pair, true));

        assertEquals(CandidatePairState.FAILED, pair.getState());
        assertEquals(CheckListState.RUNNING, stream.getCheckList().getState());
        assertEquals(2, stream.getValidPairCount());
    }

    private CandidatePair createPair(HostCandidate local, String remoteAddress, String remoteFoundation)
    {
        RemoteCandidate remote = new RemoteCandidate(
            new TransportAddress(remoteAddress, 20000, Transport.UDP),
            component,
            CandidateType.HOST_CANDIDATE,
            remoteFoundation,
            1000,
            null);
        return agent.createCandidatePair(local, remote);
    }

    /** Creates the Binding request of a check for {@code checkedPair}, with the given transaction. */
    private static Request createRequest(TransactionID transactionID, boolean useCandidate)
        throws Exception
    {
        Request request = MessageFactory.createBindingRequest(1000);
        if (useCandidate)
        {
            request.putAttribute(AttributeFactory.createUseCandidateAttribute());
        }
        request.setTransactionID(transactionID.getBytes());
        return request;
    }

    private static TransactionID createTransactionID(CandidatePair checkedPair)
    {
        TransactionID transactionID = TransactionID.createNewTransactionID();
        transactionID.setApplicationData(checkedPair);
        return transactionID;
    }

    private StunTimeoutEvent createTimeoutEvent(CandidatePair checkedPair, boolean useCandidate)
        throws Exception
    {
        TransactionID transactionID = createTransactionID(checkedPair);

        return new StunTimeoutEvent(
            agent.getStunStack(),
            createRequest(transactionID, useCandidate),
            checkedPair.getLocalCandidate().getTransportAddress(),
            transactionID);
    }

    private StunResponseEvent createErrorResponseEvent(CandidatePair checkedPair, boolean useCandidate)
        throws Exception
    {
        TransactionID transactionID = createTransactionID(checkedPair);
        Request request = createRequest(transactionID, useCandidate);
        Response response = MessageFactory.createBindingErrorResponse(ErrorCodeAttribute.BAD_REQUEST);
        response.setTransactionID(transactionID.getBytes());

        RawMessage rawMessage = RawMessage.build(
            new byte[0],
            0,
            checkedPair.getRemoteCandidate().getTransportAddress(),
            checkedPair.getLocalCandidate().getTransportAddress());

        return new StunResponseEvent(agent.getStunStack(), rawMessage, response, request, transactionID);
    }
}
