/*
 * ice4j, the OpenSource Java Solution for NAT and Firewall Traversal.
 *
 * Copyright @ 2015 Atlassian Pty Ltd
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

import java.beans.*;
import java.io.*;
import java.net.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

import org.ice4j.*;
import org.ice4j.ice.harvest.*;
import org.ice4j.socket.*;
import org.ice4j.util.*;
import org.jetbrains.annotations.*;
import org.jitsi.utils.logging2.*;

/**
 * A component is a piece of a media stream requiring a single transport
 * address; a media stream may require multiple components, each of which has
 * to work for the media stream as a whole to work. For media streams based on
 * RTP, there are two components per media stream - one for RTP, and one for
 * RTCP.
 * <p>
 *
 * @author Emil Ivov
 * @author Sebastien Vincent
 * @author Boris Grozev
 */
public class Component
    implements PropertyChangeListener, BufferHandler
{
    /**
     * The component ID to use with RTP streams.
     */
    public static final int RTP = 1;

    /**
     * The component ID to use with RTCP streams.
     */
    public static final int RTCP = 2;

    /**
     * A component id is a positive integer between 1 and 256 which identifies
     * the specific component of the media stream for which this is a candidate.
     * It MUST start at 1 and MUST increment by 1 for each component of a
     * particular candidate. For media streams based on RTP, candidates for the
     * actual RTP media MUST have a component ID of 1, and candidates for RTCP
     * MUST have a component ID of 2. Other types of media streams which
     * require multiple components MUST develop specifications which define the
     * mapping of components to component IDs. See Section 14 of RFC5245 for
     * additional discussion on extending ICE to new media streams.
     */
    private final int componentID;

    /**
     * The <tt>IceMediaStream</tt> that this <tt>Component</tt> belongs to.
     */
    private final IceMediaStream parentStream;

    /**
     * The list locally gathered candidates for this media stream.
     */
    private final List<LocalCandidate> localCandidates = new LinkedList<>();

    /**
     * The list of candidates that the peer agent sent for this stream.
     */
    private final List<RemoteCandidate> remoteCandidates = new LinkedList<>();

    /**
     * The list of candidates that the peer agent sent for this stream after
     * connectivity establishment.
     */
    private final List<RemoteCandidate> remoteUpdateCandidates
        = new LinkedList<>();

    /**
     * A <tt>Comparator</tt> that we use for sorting <tt>Candidate</tt>s by
     * their priority.
     */
    private final CandidatePrioritizer candidatePrioritizer
        = new CandidatePrioritizer();

    /**
     * The default <tt>Candidate</tt> for this component or in other words, the
     * candidate that we would have used without ICE.
     */
    private LocalCandidate defaultCandidate = null;

    /**
     * The pair that has been selected for use by ICE processing
     */
    private CandidatePair selectedPair;

    /**
     * The first pair of this component which was nominated, or {@code null} if none has been. See
     * {@link #getNominatedPair()}.
     */
    private final AtomicReference<CandidatePair> nominatedPair = new AtomicReference<>();

    /**
     * The default <tt>RemoteCandidate</tt> for this component or in other
     * words, the candidate that we would have used to communicate with the
     * remote peer if we hadn't been using ICE.
     */
    private Candidate<?> defaultRemoteCandidate = null;

    /**
     * The {@link Logger} used by {@link Component} instances.
     */
    private final Logger logger;

    /**
     * The {@link ComponentSocket} instance which, if enabled, will serve as the
     * single socket instance for this {@link Component}, merging received
     * packets from all of its candidates.
     */
    private final ComponentSocket componentSocket;

    /**
     * The public view of {@link #componentSocket}, wrapped in a
     * {@link MultiplexingDatagramSocket} for the convenience of users of the
     * library.
     * This is the instance which should be used by applications for
     * reading/writing application data.
     */
    private final MultiplexingDatagramSocket socket;

    /**
     * A wrapper around {@link #socket}, kept only to help preserve the old
     * API (see {@link LocalCandidate#getIceSocketWrapper()} and
     * {@link CandidatePair#getIceSocketWrapper()})
     */
    @Deprecated
    private final IceSocketWrapper socketWrapper;

    /**
     * The {@link KeepAliveStrategy} used by this component to select which
     * pairs are to be kept alive.
     */
    private final KeepAliveStrategy keepAliveStrategy;

    /**
     * The set of pairs which this component wants to keep alive. Modifications are synchronized on the set itself (so
     * that compound operations such as check-then-add are atomic), while iteration is lock-free.
     */
    private final Set<CandidatePair> keepAlivePairs = Collections.newSetFromMap(new ConcurrentHashMap<>());

    /**
     * The time at which each keep-alive pair currently in the FAILED state first failed (since it was last
     * SUCCEEDED). Used to remove pairs which have been failed for too long, see {@link #failedKeepAlivePairTimeout}.
     */
    private final Map<CandidatePair, Instant> keepAlivePairsFailedSince = new ConcurrentHashMap<>();

    /**
     * How long a keep-alive pair (other than the selected pair) may stay FAILED before it is removed from
     * {@link #keepAlivePairs}. Zero or negative disables the removal.
     */
    private final Duration failedKeepAlivePairTimeout = AgentConfig.config.getKeepAliveFailedPairTimeout();

    /**
     * The time at which pairs were removed from {@link #keepAlivePairs} because they had been failed for too long (or
     * evicted). Such a pair is not added again (for re-checking) until {@link #failedKeepAlivePairTimeout} has passed.
     */
    private final Map<CandidatePair, Instant> keepAlivePairsRemovedAt = new ConcurrentHashMap<>();

    /**
     * The maximum number of pairs in {@link #keepAlivePairs}. Zero or negative means no limit.
     */
    private final int maxKeepAlivePairs = AgentConfig.config.getMaxKeepAlivePairs();

    /**
     * The clock used to measure how long keep-alive pairs have been failed. Replaceable for tests.
     */
    private Clock clock = Clock.systemUTC();

    /**
     * External callback for the push API. Called with every packet received via {@link #handleBuffer(Buffer)}.
     */
    private BufferHandler bufferCallback = null;

    /**
     * The remote address of the last received payload packet.
     */
    private volatile SocketAddress lastReceivedFrom = null;

    /**
     * Creates a new <tt>Component</tt> with the specified <tt>componentID</tt>
     * as a child of the specified <tt>IceMediaStream</tt>.
     *
     * @param componentID the id of this component.
     * @param mediaStream the {@link IceMediaStream} instance that would be the
     * parent of this component.
     * @deprecated
     */
    protected Component(int componentID,
                        IceMediaStream mediaStream,
                        KeepAliveStrategy keepAliveStrategy,
                        Logger parentLogger)
    {
        this(componentID, mediaStream, keepAliveStrategy, true, parentLogger);
    }

    /**
     * Creates a new <tt>Component</tt> with the specified <tt>componentID</tt>
     * as a child of the specified <tt>IceMediaStream</tt>.
     *
     * @param componentID the id of this component.
     * @param mediaStream the {@link IceMediaStream} instance that would be the
     * parent of this component.
     * @param useComponentSocket whether the component socket should be used.
     */
    protected Component(int componentID,
                        IceMediaStream mediaStream,
                        KeepAliveStrategy keepAliveStrategy,
                        boolean useComponentSocket,
                        Logger parentLogger)
    {
        // the max value for componentID is 256
        this.componentID = componentID;
        this.parentStream = mediaStream;
        this.keepAliveStrategy
            = Objects.requireNonNull(keepAliveStrategy, "keepAliveStrategy");
        this.logger = parentLogger.createChildLogger(
                this.getClass().getName(),
                Collections.singletonMap("componentId", Integer.toString(componentID))
        );

        if (useComponentSocket)
        {
            try
            {
                componentSocket = new ComponentSocket(this, logger);
                socket = new MultiplexingDatagramSocket(componentSocket);
                socketWrapper = new IceUdpSocketWrapper(socket);
            }
            catch (SocketException se)
            {
                throw new RuntimeException(se);
            }
        }
        else
        {
            componentSocket = null;
            socket = null;
            socketWrapper = null;
        }

        mediaStream.addPairChangeListener(this);
    }

    public KeepAliveStrategy getKeepAliveStrategy()
    {
        return keepAliveStrategy;
    }

    /**
     * Add a local candidate to this component. The method should only be
     * accessed and local candidates added by the candidate harvesters
     * registered with the agent.
     *
     * @param candidate the candidate object to be added
     *
     * @return <tt>true</tt> if we actually added the new candidate or
     * <tt>false</tt> in case we didn't because it was redundant to an existing
     * candidate.
     */
    public boolean addLocalCandidate(LocalCandidate candidate)
    {
        Agent agent = getParentStream().getParentAgent();

        //assign foundation.
        agent.getFoundationsRegistry().assignFoundation(candidate);

        synchronized(localCandidates)
        {
            //check if we already have such a candidate (redundant)
            LocalCandidate redundantCandidate = findRedundant(candidate);

            if (redundantCandidate != null)
            {
                //if we get here, then it's clear we won't be adding anything
                //we will just update something at best. We purposefully don't
                //care about priorities because allowing candidate replace is
                //tricky to handle on the signalling layer with trickle
                return false;
            }

            //assign the local preference and compute the priority. We do
            //this while holding the lock, and for a candidate which we are
            //about to add, so that the candidate gets a local preference which
            //none of the candidates of its type in this component has.
            candidate.assignLocalPreference();
            candidate.computePriority();

            localCandidates.add(candidate);

            //we are done adding ... now let's just order by priority.
            Collections.sort(localCandidates);

            return true;
        }
    }

    /**
     * Returns a copy of the list containing all local candidates currently
     * registered in this component.
     *
     * @return Returns a copy of the list containing all local candidates
     * currently registered in this <tt>Component</tt>.
     */
    public List<LocalCandidate> getLocalCandidates()
    {
        synchronized(localCandidates)
        {
            return new ArrayList<>(localCandidates);
        }
    }

    /**
     * Returns the number of local host candidates currently registered in this
     * <tt>Component</tt>.
     *
     * @return the number of local host candidates currently registered in this
     * <tt>Component</tt>.
     */
    public int countLocalHostCandidates()
    {
        synchronized(localCandidates)
        {
            int count = 0;
            for (Candidate<?> cand : localCandidates)
            {
                if ((cand.getType() == CandidateType.HOST_CANDIDATE)
                        && !cand.isVirtual())
                {
                    count++;
                }
            }

            return count;
        }
    }

    /**
     * Returns the number of all local candidates currently registered in this
     * <tt>Component</tt>.
     *
     * @return the number of all local candidates currently registered in this
     * <tt>Component</tt>.
     */
    public int getLocalCandidateCount()
    {
        synchronized(localCandidates)
        {
            return localCandidates.size();
        }
    }

    /**
     * Adds a remote <tt>Candidate</tt>s to this media-stream
     * <tt>Component</tt>.
     *
     * @param candidate the <tt>Candidate</tt> instance to add.
     */
    public void addRemoteCandidate(RemoteCandidate candidate)
    {
        logger.info("Add remote candidate for " + toShortString()
                            + ": " + candidate.toRedactedShortString());

        synchronized(remoteCandidates)
        {
            remoteCandidates.add(candidate);
        }
    }

    /**
     * Update the media-stream <tt>Component</tt> with the specified
     * <tt>Candidate</tt>s. This would happen when performing trickle ICE.
     *
     * @param candidate new <tt>Candidate</tt> to add.
     */
    public void addUpdateRemoteCandidates(RemoteCandidate candidate)
    {
        logger.info("Update remote candidate for " + toShortString() + ": " +
                candidate.getTransportAddress());

        List<RemoteCandidate> existingCandidates = new LinkedList<>();
        synchronized (remoteCandidates)
        {
            existingCandidates.addAll(remoteCandidates);
        }

        synchronized(remoteUpdateCandidates)
        {
            existingCandidates.addAll(remoteUpdateCandidates);

            // Make sure we add no duplicates
            TransportAddress transportAddress = candidate.getTransportAddress();
            CandidateType type = candidate.getType();
            for (RemoteCandidate existingCandidate : existingCandidates)
            {
                if (transportAddress
                        .equals(existingCandidate.getTransportAddress())
                    && type == existingCandidate.getType())
                {
                    logger.info("Not adding duplicate remote candidate: "
                                    + candidate.getTransportAddress());
                    return;
                }
            }

            remoteUpdateCandidates.add(candidate);
        }
    }

    /**
     * Update ICE processing with new <tt>Candidate</tt>s.
     */
    public void updateRemoteCandidates()
    {
        List<CandidatePair> checkList;
        List<RemoteCandidate> newRemoteCandidates;

        synchronized(remoteUpdateCandidates)
        {
            if (remoteUpdateCandidates.size() == 0)
                return;

            newRemoteCandidates = new LinkedList<>(remoteUpdateCandidates);

            List<LocalCandidate> localCnds = getLocalCandidates();

            // remove UPnP base from local candidate
            LocalCandidate upnpBase = null;
            for (LocalCandidate lc : localCnds)
            {
                if (lc instanceof UPNPCandidate)
                {
                    upnpBase = lc.getBase();
                }
            }

            checkList = new Vector<>();

            for (LocalCandidate localCnd : localCnds)
            {
                if (localCnd == upnpBase)
                    continue;

                //pair each of the new remote candidates with each of our locals
                for (RemoteCandidate remoteCnd : remoteUpdateCandidates)
                {
                    if (localCnd.canReach(remoteCnd)
                            && remoteCnd.getTransportAddress().getPort() != 0)
                    {
                        // A single LocalCandidate might be/become connected
                        // to more more than one remote address, and that's ok
                        // (that is, we need to form pairs with them all).
                        /*
                        if (localCnd.getTransport() == Transport.TCP &&
                            localCnd.getIceSocketWrapper().getTCPSocket().
                                isConnected())
                        {
                            if (!localCnd.getIceSocketWrapper().getTCPSocket().
                                getRemoteSocketAddress().equals(
                                    remoteCnd.getTransportAddress()))
                            {
                                continue;
                            }
                        }
                        */

                        CandidatePair pair
                            = getParentStream()
                                .getParentAgent()
                                    .createCandidatePair(localCnd, remoteCnd);
                        checkList.add(pair);
                    }
                }
            }
            remoteUpdateCandidates.clear();
        }

        synchronized (remoteCandidates)
        {
            remoteCandidates.addAll(newRemoteCandidates);
        }

        //sort and prune update checklist
        Collections.sort(checkList, CandidatePair.comparator);
        parentStream.pruneCheckList(checkList);

        if (parentStream.getCheckList().getState().equals(
                CheckListState.RUNNING))
        {
            //add the updated CandidatePair list to the currently running
            //checklist
            CheckList streamCheckList = parentStream.getCheckList();
            synchronized(streamCheckList)
            {
                for (CandidatePair pair : checkList)
                {
                    /* Check whether the pair is already in the check list.
                     * (This can happen for pairs with remote peer-reflexive candidates,
                     *  since those candidates aren't added to the candidate list even
                     *  though the pair is added to the check list).
                     */
                    CandidatePair existingPair
                        = streamCheckList.findPairMatching(pair.getLocalCandidate(), pair.getRemoteCandidate());
                    if (existingPair != null)
                    {
                        logger.info("existing Pair updated: " +
                            existingPair.toRedactedShortString() +
                            " to " + pair.toRedactedShortString() + ".");
                        existingPair.setRemoteCandidate(pair.getRemoteCandidate());
                        existingPair.computePriority();
                    }
                    else
                    {
                        streamCheckList.add(pair);
                        logger.info("new Pair added: " + pair.toRedactedShortString()
                            + ".");
                    }
                }
            }
        }
    }

    /**
     * Returns a copy of the list containing all remote candidates currently
     * registered in this component.
     *
     * @return Returns a copy of the list containing all remote candidates
     * currently registered in this <tt>Component</tt>.
     */
    public List<RemoteCandidate> getRemoteCandidates()
    {
        synchronized(remoteCandidates)
        {
            return new ArrayList<>(remoteCandidates);
        }
    }

    /**
     * Adds a List of remote <tt>Candidate</tt>s as reported by a remote agent.
     *
     * @param candidates the <tt>List</tt> of <tt>Candidate</tt>s reported by
     * the remote agent for this component.
     */
    public void addRemoteCandidates(List<RemoteCandidate> candidates)
    {
        synchronized(remoteCandidates)
        {
            remoteCandidates.addAll(candidates);
        }
    }

    /**
     * Returns the number of all remote candidates currently registered in this
     * <tt>Component</tt>.
     *
     * @return the number of all remote candidates currently registered in this
     * <tt>Component</tt>.
     */
    public int getRemoteCandidateCount()
    {
        synchronized(remoteCandidates)
        {
            return remoteCandidates.size();
        }
    }

    /**
     * Returns a reference to the <tt>IceMediaStream</tt> that this
     * <tt>Component</tt> belongs to.
     *
     * @return  a reference to the <tt>IceMediaStream</tt> that this
     * <tt>Component</tt> belongs to.
     */
    public IceMediaStream getParentStream()
    {
        return parentStream;
    }

    /**
     * Returns the ID of this <tt>Component</tt>. For RTP/RTCP flows this would
     * be <tt>1</tt> for RTP and 2 for <tt>RTCP</tt>.
     *
     * @return the ID of this <tt>Component</tt>.
     */
    public int getComponentID()
    {
        return componentID;
    }

    /**
     * Returns a <tt>String</tt> representation of this <tt>Component</tt>
     * containing its ID, parent stream name and any existing candidates.
     *
     * @return  a <tt>String</tt> representation of this <tt>Component</tt>
     * containing its ID, parent stream name and any existing candidates.
     */
    public String toString()
    {
        StringBuffer buff
            = new StringBuffer("Component id=").append(getComponentID());

        buff.append(" parent stream=").append(getParentStream().getName());

        //local candidates
        int localCandidatesCount = getLocalCandidateCount();

        if (localCandidatesCount > 0)
        {
            buff.append("\n")
                .append(localCandidatesCount)
                .append(" Local candidates:");
            buff.append("\ndefault candidate: ").append(getDefaultCandidate());

            synchronized(localCandidates)
            {
                for (Candidate<?> cand : localCandidates)
                {
                    buff.append('\n').append(cand.toString());
                }
            }
        }
        else
        {
            buff.append("\nno local candidates.");
        }

        //remote candidates
        int remoteCandidatesCount = getRemoteCandidateCount();

        if (remoteCandidatesCount > 0)
        {
            buff.append("\n")
                .append(remoteCandidatesCount)
                .append(" Remote candidates:");
            Candidate<?> defaultRemoteCandidate = getDefaultRemoteCandidate();
            buff.append("\ndefault remote candidate: ");
            if (defaultRemoteCandidate != null)
            {
                buff.append(defaultRemoteCandidate.toRedactedString());
            }
            else
            {
                buff.append("null");
            }

            synchronized(remoteCandidates)
            {
                for (RemoteCandidate cand : remoteCandidates)
                {
                    buff.append("\n").append(cand.toRedactedString());
                }
            }
        }
        else
        {
            buff.append("\nno remote candidates.");
        }

        return buff.toString();
    }

    /**
     * Returns a short <tt>String</tt> representation of this
     * <tt>Component</tt>.
     *
     * @return a short <tt>String</tt> representation of this
     * <tt>Component</tt>.
     */
    public String toShortString()
    {
        return parentStream.getName() + "." + getName();
    }

    /**
     * Computes the priorities of all <tt>Candidate</tt>s and then sorts them
     * accordingly.
     *
     * @deprecated candidates are now being prioritized upon addition and
     * calling this method is no longer necessary.
     */
    @Deprecated
    protected void prioritizeCandidates()
    {
        synchronized(localCandidates)
        {
            LocalCandidate[] candidates
                = new LocalCandidate[localCandidates.size()];

            localCandidates.toArray(candidates);

            //first compute the actual priorities
            for (Candidate<?> cand : candidates)
            {
                cand.computePriority();
            }

            //sort
            Arrays.sort(candidates, candidatePrioritizer);

            //now re-add the candidates in the order they've been sorted in.
            localCandidates.clear();
            for (LocalCandidate cand : candidates)
                localCandidates.add(cand);
        }
    }

    /**
     * Eliminates redundant candidates, removing them from the specified
     * <tt>component</tt>.  A candidate is redundant if its transport address
     * equals another candidate, and its base equals the base of that other
     * candidate.  Note that two candidates can have the same transport address
     * yet have different bases, and these would not be considered redundant.
     * Frequently, a server reflexive candidate and a host candidate will be
     * redundant when the agent is not behind a NAT.  The agent SHOULD eliminate
     * the redundant candidate with the lower priority which is why we have to
     * run this method only after prioritizing candidates.
     *
     * @deprecated redundancies are now being detected upon addition of
     * candidates and calling this method is no longer necessary.
     */
    @Deprecated
    protected void eliminateRedundantCandidates()
    {
        /*
         * Find and remove all candidates that have the same address and base as
         * cand and a lower priority. The algorithm implemented bellow does rely
         * on localCandidates being ordered in decreasing order (as said in its
         * javadoc that the eliminateRedundantCandidates method is called only
         * after prioritizeCandidates.
         */
        synchronized (localCandidates)
        {
            for (int i = 0; i < localCandidates.size(); i++)
            {
                LocalCandidate cand = localCandidates.get(i);

                for (int j = i + 1; j < localCandidates.size();)
                {
                    LocalCandidate cand2 = localCandidates.get(j);

                    if ((cand != cand2)
                            && cand.getTransportAddress().equals(
                                    cand2.getTransportAddress())
                            && haveEqualBases(cand, cand2)
                            && (cand.getPriority() >= cand2.getPriority()))
                    {
                        localCandidates.remove(j);
                        logger.trace(() -> "eliminating redundant cand: "+ cand2);
                    }
                    else
                        j++;
                }
            }
        }
    }

    /**
     * Finds and returns the first candidate that is redundant to <tt>cand</tt>.
     * A candidate is redundant if its transport address equals another
     * candidate, and its base equals the base of that other candidate. Note
     * that two candidates can have the same transport address yet have
     * different bases, and these would not be considered redundant. Frequently,
     * a server reflexive candidate and a host candidate will be redundant when
     * the agent is not behind a NAT. This is called before <tt>cand</tt> is
     * given a priority (see {@link #addLocalCandidate(LocalCandidate)}), so
     * priorities play no part: the candidate which is already in this
     * component is the one that is kept.
     *
     * @param cand the {@link LocalCandidate} that we'd like to check for
     * redundancies.
     *
     * @return the first candidate that is redundant to <tt>cand</tt> or
     * <tt>null</tt> if there is no such candidate.
     */
    private LocalCandidate findRedundant(LocalCandidate cand)
    {
        synchronized (localCandidates)
        {
            for (LocalCandidate redundantCand : localCandidates)
            {
                if ((cand != redundantCand)
                        && cand.getTransportAddress().equals(
                                redundantCand.getTransportAddress())
                        && haveEqualBases(cand, redundantCand))
                {
                    return redundantCand;
                }
            }
        }

        return null;
    }

    /**
     * Determines whether two local candidates have equal bases.
     *
     * @param cand a {@link LocalCandidate}.
     * @param otherCand another {@link LocalCandidate}.
     * @return <tt>true</tt> if the bases of the two candidates are equal.
     * @see #areSameCandidate(LocalCandidate, LocalCandidate)
     */
    private static boolean haveEqualBases(LocalCandidate cand,
                                          LocalCandidate otherCand)
    {
        return areSameCandidate(cand.getBase(), otherCand.getBase());
    }

    /**
     * Determines whether two local candidates stand for the same candidate:
     * they have the same type and transport address, and either both are their
     * own base (e.g. host candidates) or their bases stand for the same
     * candidate. Unlike {@link Candidate#equals(Object)} this does not compare
     * priorities and foundations: a candidate gets its priority only once it
     * is known not to be redundant, and one which is rejected never gets one.
     *
     * @param cand a {@link LocalCandidate}, or <tt>null</tt>.
     * @param otherCand another {@link LocalCandidate}, or <tt>null</tt>.
     * @return <tt>true</tt> if the two stand for the same candidate.
     */
    private static boolean areSameCandidate(LocalCandidate cand,
                                            LocalCandidate otherCand)
    {
        if (cand == otherCand)
            return true;
        if (cand == null || otherCand == null)
            return false;

        if (cand.getType() != otherCand.getType()
                || !cand.getTransportAddress().equals(
                        otherCand.getTransportAddress()))
        {
            return false;
        }

        LocalCandidate base = cand.getBase();
        LocalCandidate otherBase = otherCand.getBase();

        if (base == cand || otherBase == otherCand)
            return base == cand && otherBase == otherCand;

        return areSameCandidate(base, otherBase);
    }

    /**
     * Determines whether a local candidate of this component, other than
     * <tt>candidate</tt> and with the same type, has been assigned the
     * specified local preference.
     *
     * @param candidate the candidate that a local preference is being chosen
     * for.
     * @param localPreference the local preference to look for.
     * @return <tt>true</tt> if another local candidate of this component with
     * the type of <tt>candidate</tt> has <tt>localPreference</tt>.
     */
    boolean isLocalPreferenceInUse(Candidate<?> candidate, int localPreference)
    {
        synchronized (localCandidates)
        {
            for (LocalCandidate other : localCandidates)
            {
                if (other != candidate
                        && other.getType() == candidate.getType()
                        && other.hasLocalPreference(localPreference))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns the <tt>Candidate</tt> that has been selected as the default
     * for this <tt>Component</tt> or <tt>null</tt> if no such
     * <tt>Candidate</tt> has been selected yet. A candidate is said to be
     * default if it would be the target of media from a non-ICE peer;
     *
     * @return the <tt>Candidate</tt> that has been selected as the default for
     * this <tt>Component</tt> or <tt>null</tt> if no such <tt>Candidate</tt>
     * has been selected yet
     */
    public LocalCandidate getDefaultCandidate()
    {
        return defaultCandidate;
    }

    /**
     * Returns the <tt>Candidate</tt> that the remote party has reported as
     * default for this <tt>Component</tt> or <tt>null</tt> if no such
     * <tt>Candidate</tt> has been reported yet. A candidate is said to be
     * default if it would be the target of media from a non-ICE peer;
     *
     * @return the <tt>Candidate</tt> that the remote party has reported as
     * default for this <tt>Component</tt> or <tt>null</tt> if no such
     * <tt>Candidate</tt> has reported yet.
     */
    public Candidate<?> getDefaultRemoteCandidate()
    {
        return defaultRemoteCandidate;
    }

    /**
     * Sets the <tt>Candidate</tt> that the remote party has reported as
     * default for this <tt>Component</tt>. A candidate is said to be
     * default if it would be the target of media from a non-ICE peer;
     *
     * @param candidate the <tt>Candidate</tt> that the remote party has
     * reported as default for this <tt>Component</tt>.
     */
    public void setDefaultRemoteCandidate(Candidate<?> candidate)
    {
        this.defaultRemoteCandidate = candidate;
    }

    /**
     * Selects a <tt>Candidate</tt> that should be considered as the default
     * for this <tt>Component</tt>. A candidate is said to be default if it
     * would be the target of media from a non-ICE peer;
     * <p>
     * The ICE specification RECOMMENDEDs that default candidates be chosen
     * based on the likelihood of those candidates to work with the peer that is
     * being contacted. It is RECOMMENDED that the default candidates are the
     * relayed candidates (if relayed candidates are available), server
     * reflexive candidates (if server reflexive candidates are available), and
     * finally host candidates.
     * </p>
     */
    protected void selectDefaultCandidate()
    {
        synchronized(localCandidates)
        {
            for (LocalCandidate cand : localCandidates)
            {
                if ((defaultCandidate == null)
                        || (defaultCandidate.getDefaultPreference()
                                < cand.getDefaultPreference()))
                {
                    defaultCandidate = cand;
                }
            }
        }
    }

    /**
     * Releases all resources allocated by this <tt>Component</tt> and its
     * <tt>Candidate</tt>s like sockets for example.
     */
    protected void free()
    {
        synchronized (localCandidates)
        {
            /*
             * Since the sockets of the non-HostCandidate LocalCandidates may
             * depend on the socket of the HostCandidate for which they have
             * been harvested, order the freeing.
             */
            CandidateType[] candidateTypes
                = new CandidateType[]
                        {
                            CandidateType.RELAYED_CANDIDATE,
                            CandidateType.PEER_REFLEXIVE_CANDIDATE,
                            CandidateType.SERVER_REFLEXIVE_CANDIDATE
                        };

            for (CandidateType candidateType : candidateTypes)
            {
                Iterator<LocalCandidate> localCandidateIter
                    = localCandidates.iterator();

                while (localCandidateIter.hasNext())
                {
                    LocalCandidate localCandidate = localCandidateIter.next();

                    if (candidateType.equals(localCandidate.getType()))
                    {
                        free(localCandidate);
                        localCandidateIter.remove();
                    }
                }
            }

            // Free whatever's left.
            Iterator<LocalCandidate> localCandidateIter
                = localCandidates.iterator();

            while (localCandidateIter.hasNext())
            {
                LocalCandidate localCandidate = localCandidateIter.next();

                free(localCandidate);
                localCandidateIter.remove();
            }
        }

        getParentStream().removePairStateChangeListener(this);
        keepAlivePairs.clear();
        keepAlivePairsFailedSince.clear();
        keepAlivePairsRemovedAt.clear();
        if (componentSocket != null)
        {
            componentSocket.close();
        }
        if (socket != null)
        {
            socket.close();
        }
    }

    /**
     * Frees a specific <tt>LocalCandidate</tt> and swallows any
     * <tt>Throwable</tt> it throws while freeing itself in order to prevent its
     * failure to affect the rest of the execution.
     *
     * @param localCandidate the <tt>LocalCandidate</tt> to be freed
     */
    private void free(LocalCandidate localCandidate)
    {
        try
        {
            localCandidate.free();
        }
        catch (Throwable t)
        {
            /*
             * Don't let the failing of a single LocalCandidate to free itself
             * to fail the freeing of the other LocalCandidates.
             */
            if (t instanceof ThreadDeath)
                throw (ThreadDeath) t;
            logger.info(() -> "Failed to free LocalCandidate: " + localCandidate);
        }
    }

    /**
     * Returns the local <tt>LocalCandidate</tt> with the specified
     * <tt>localAddress</tt> if it belongs to this component or <tt>null</tt>
     * if it doesn't.
     *
     * @param localAddress the {@link TransportAddress} we are looking for.
     *
     * @return  the local <tt>LocalCandidate</tt> with the specified
     * <tt>localAddress</tt> if it belongs to this component or <tt>null</tt>
     * if it doesn't.
     */
    public LocalCandidate findLocalCandidate(TransportAddress localAddress)
    {
        return findLocalCandidate(localAddress, null);
    }

    /**
     * Returns the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to this component or <tt>null</tt>
     * if it doesn't. If {@code base} is also specified, tries to find a
     * candidate whose base matches {@code base}. If no candidate matches both
     * {@code address} and {@code base}, logs a warning and returns the first
     * (highest-priority) candidate that matches {@code address}.
     *
     * @param address the {@link TransportAddress} we are looking for.
     * @param base an optional base to match.
     *
     * @return  the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to this component or <tt>null</tt>
     * if it doesn't.
     */
    public LocalCandidate findLocalCandidate(TransportAddress address, LocalCandidate base)
    {
        // The first candidate matching `address` regardless of `base`. Fall
        // back to it if no candidate matches both `address` and `base`.
        LocalCandidate addressMatch = null;

        // Other threads may add or remove local candidates at the same time
        // (e.g. a peer reflexive candidate found while processing another
        // connectivity check response), so iterate with the lock held.
        synchronized (localCandidates)
        {
            for (LocalCandidate localCandidate : localCandidates)
            {
                if (localCandidate.getTransportAddress().equals(address))
                {
                    if (base == null || base.equals(localCandidate.getBase()))
                    {
                        return localCandidate;
                    }
                    if (addressMatch == null)
                    {
                        addressMatch = localCandidate;
                    }
                }
            }
        }

        // Prefer to build the log message after releasing the lock, to keep
        // the critical section short. Candidate.toString() can look up the
        // related candidate, which calls findLocalCandidate() again.
        if (addressMatch != null)
        {
            logger.warn("Returning a candidate matching the address, "
                    + "while no candidates match both address ("
                    + address + ") and base (" + base +"): " + addressMatch
                    + " with base " + addressMatch.getBase());
        }

        return addressMatch;
    }

    /**
     * Returns the remote <tt>Candidate</tt> with the specified
     * <tt>remoteAddress</tt> if it belongs to this {@link Component} or
     * <tt>null</tt> if it doesn't.
     *
     * @param remoteAddress the {@link TransportAddress} we are looking for.
     *
     * @return the remote <tt>RemoteCandidate</tt> with the specified
     * <tt>remoteAddress</tt> if it belongs to this component or <tt>null</tt>
     * if it doesn't.
     */
    public RemoteCandidate findRemoteCandidate(TransportAddress remoteAddress)
    {
        // Other threads may modify the remote candidates at the same time, so
        // iterate with the lock held. The lock is only used for getters and
        // equals() here, so holding it does not nest other locks.
        synchronized (remoteCandidates)
        {
            for (RemoteCandidate remoteCnd : remoteCandidates)
            {
                if (remoteCnd.getTransportAddress().equals(remoteAddress))
                {
                    return remoteCnd;
                }
            }
        }

        return null;
    }

    /**
     * Sets the {@link CandidatePair} selected for use by ICE processing and
     * that the application would use.
     *
     * @param pair the {@link CandidatePair} selected for use by ICE processing.
     */
    protected void setSelectedPair(CandidatePair pair)
    {
        synchronized (keepAlivePairs)
        {
            // Set the selected pair before adding it to the set, so that it is recognized as selected by any
            // concurrent operation on the set.
            this.selectedPair = pair;

            if (keepAliveStrategy == KeepAliveStrategy.SELECTED_ONLY)
            {
                keepAlivePairs.clear();
            }
            else
            {
                // The selected pair takes the place of any equivalent pair (e.g. the host pair when the selected pair
                // uses the mapped address of the same socket).
                keepAlivePairs.removeIf(
                    existing -> !existing.equals(pair) && haveSameSocketAndRemoteAddress(existing, pair));
            }
            keepAlivePairs.add(pair);

            // The selected pair is always added. Make room for it if necessary.
            while (maxKeepAlivePairs > 0 && keepAlivePairs.size() > maxKeepAlivePairs)
            {
                CandidatePair evict = findKeepAlivePairToEvict();
                if (evict == null)
                {
                    break;
                }
                removeKeepAlivePair(evict, "to make room for the selected pair.");
            }
        }

        // The connectivity checks have given consent for the selected pair. The response to a check records the
        // consent only for a pair which is already selected, so record it here for a pair which succeeded earlier.
        if (pair != null)
        {
            pair.setInitialConsentFreshness();
        }
    }

    /**
     * Adds {@code pair} to the set of keep-alive pairs, unless the set already contains it or a pair equivalent to it
     * (see {@link #haveSameSocketAndRemoteAddress(CandidatePair, CandidatePair)}), or the set is full and no pair can
     * be evicted to make room. A failed pair can always be evicted. A succeeded pair can only be evicted for a pair
     * which has succeeded and has a higher priority, so that remote peers can not displace working pairs by
     * advertising high-priority candidates for pairs which have not succeeded.
     * @return {@code true} if the pair was added.
     */
    boolean addKeepAlivePair(CandidatePair pair)
    {
        synchronized (keepAlivePairs)
        {
            if (keepAlivePairs.contains(pair))
            {
                return false;
            }
            for (CandidatePair existing : keepAlivePairs)
            {
                if (haveSameSocketAndRemoteAddress(existing, pair))
                {
                    logger.debug(() -> "Not adding keep-alive pair " + pair.toRedactedShortString()
                            + ", equivalent to " + existing.toRedactedShortString());
                    return false;
                }
            }
            Instant now = clock.instant();
            if (pair.getState() != CandidatePairState.SUCCEEDED)
            {
                // A pair which has not succeeded is added in order to re-check it. Don't do that too often for a
                // pair which we have recently removed.
                keepAlivePairsRemovedAt.values().removeIf(t -> !t.plus(failedKeepAlivePairTimeout).isAfter(now));
                if (keepAlivePairsRemovedAt.containsKey(pair))
                {
                    logger.debug(() -> "Not adding keep-alive pair " + pair.toRedactedShortString()
                            + ", it was recently removed.");
                    return false;
                }
            }

            if (maxKeepAlivePairs > 0 && keepAlivePairs.size() >= maxKeepAlivePairs)
            {
                CandidatePair evict = findKeepAlivePairToEvict();
                boolean canEvict = evict != null
                    && (keepAlivePairsFailedSince.containsKey(evict)
                        || (pair.getState() == CandidatePairState.SUCCEEDED
                            && evict.getPriority() < pair.getPriority()));
                if (!canEvict)
                {
                    logger.debug(() -> "Not adding keep-alive pair " + pair.toRedactedShortString()
                            + ", already keeping alive " + keepAlivePairs.size() + " pairs.");
                    return false;
                }
                removeKeepAlivePair(evict, "to make room for " + pair.toRedactedShortString());
            }

            keepAlivePairs.add(pair);
            keepAlivePairsRemovedAt.remove(pair);
            if (pair.getState() == CandidatePairState.FAILED)
            {
                // A pair which is added while already failed gets the full timeout from now.
                keepAlivePairsFailedSince.put(pair, now);
            }
            else
            {
                keepAlivePairsFailedSince.remove(pair);
            }
            return true;
        }
    }

    /**
     * Removes a pair from the set of keep-alive pairs. Must be called with the lock on {@link #keepAlivePairs} held.
     * @param reason a description of the reason for the removal, for logging.
     */
    private void removeKeepAlivePair(CandidatePair pair, String reason)
    {
        keepAlivePairs.remove(pair);
        keepAlivePairsFailedSince.remove(pair);
        keepAlivePairsRemovedAt.put(pair, clock.instant());
        logger.info("Removing keep-alive pair " + pair.toRedactedShortString() + " " + reason);
    }

    /**
     * Finds the keep-alive pair to evict when the set is full: a currently failed pair if there is one (the one which
     * failed first), otherwise the pair with the lowest priority. The selected pair is never evicted.
     * @return the pair to evict, or {@code null} if there is no candidate.
     */
    private CandidatePair findKeepAlivePairToEvict()
    {
        CandidatePair evict = null;
        Instant evictFailedSince = null;
        for (CandidatePair candidate : keepAlivePairs)
        {
            if (candidate.equals(selectedPair))
            {
                continue;
            }
            Instant failedSince = keepAlivePairsFailedSince.get(candidate);
            boolean better;
            if (evict == null)
            {
                better = true;
            }
            else if (failedSince != null || evictFailedSince != null)
            {
                // Prefer to evict failed pairs, and among those the one which failed first.
                better = failedSince != null
                    && (evictFailedSince == null || failedSince.isBefore(evictFailedSince));
            }
            else
            {
                better = candidate.getPriority() < evict.getPriority();
            }
            if (better)
            {
                evict = candidate;
                evictFailedSince = failedSince;
            }
        }
        return evict;
    }

    /**
     * Handles a keep-alive pair transitioning to (or staying in) the FAILED state: removes it from the set of
     * keep-alive pairs if it has been failed for longer than {@link #failedKeepAlivePairTimeout}. The selected pair
     * is never removed. Keep-alive checks continue to be sent to a failed pair until it is removed, so it can recover
     * (which resets the timer).
     */
    private void maybeRemoveFailedKeepAlivePair(CandidatePair pair)
    {
        synchronized (keepAlivePairs)
        {
            if (!keepAlivePairs.contains(pair) || pair.equals(selectedPair))
            {
                return;
            }

            Instant now = clock.instant();
            Instant failedSince = keepAlivePairsFailedSince.putIfAbsent(pair, now);
            if (failedSince == null)
            {
                // This is the first failure, start the timer.
                return;
            }

            if (failedKeepAlivePairTimeout.isZero() || failedKeepAlivePairTimeout.isNegative())
            {
                // Removal is disabled. We still track the failure above.
                return;
            }

            Duration failedFor = Duration.between(failedSince, now);
            if (failedFor.compareTo(failedKeepAlivePairTimeout) >= 0)
            {
                removeKeepAlivePair(pair, "failed for " + failedFor.toMillis() + " ms.");
            }
        }
    }

    /**
     * Sets the clock used to measure how long keep-alive pairs have been failed. For tests.
     */
    void setClock(Clock clock)
    {
        this.clock = Objects.requireNonNull(clock);
    }

    /**
     * @return {@code true} if this component's keep-alive strategy calls for keeping {@code pair} alive (once it
     * succeeds), not counting the selected pair which is always kept alive.
     */
    boolean wantsKeepAlive(CandidatePair pair)
    {
        switch (keepAliveStrategy)
        {
        case ALL_SUCCEEDED:
            return true;
        case SELECTED_AND_TCP:
            Transport transport = pair.getLocalCandidate().getTransport();
            // Pairs with a remote TCP port 9 cannot be checked. Instead, the corresponding pair with the peer
            // reflexive candidate needs to be checked. However, we observe such pairs transitioning into the SUCCEEDED
            // state. Ignore them.
            return (transport == Transport.TCP || transport == Transport.SSLTCP)
                && pair.getRemoteCandidate().getTransportAddress().getPort() != 9;
        case SELECTED_ONLY:
        default:
            return false;
        }
    }

    /**
     * @return {@code true} if one of the pairs which this component keeps alive has {@code remoteAddress} as its
     * remote address.
     */
    boolean hasKeepAlivePairForRemoteAddress(TransportAddress remoteAddress)
    {
        for (CandidatePair pair : keepAlivePairs)
        {
            if (pair.getRemoteCandidate().getTransportAddress().equals(remoteAddress))
            {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns whether two pairs use the same local socket (i.e. their local candidates have the same base) to reach
     * the same remote address. This is the case for the pair with a host candidate and the pair with a server
     * reflexive (or otherwise mapped) candidate derived from it.
     * <p>
     * Two such pairs are equivalent for the purpose of keep-alives: keeping both alive is redundant.
     * <p>
     * They are also the same pair for an incoming connectivity check. A check which the remote agent sends on either
     * of them arrives on the same local socket from the same remote address, and the agent finds it in the check list
     * as the pair whose local candidate is the base. For this reason
     * {@link CheckList#handleNominationConfirmed(CandidatePair)} keeps that pair in the check list.
     */
    static boolean haveSameSocketAndRemoteAddress(CandidatePair a, CandidatePair b)
    {
        return getBaseAddress(a).equals(getBaseAddress(b))
            && a.getRemoteCandidate().getTransportAddress().equals(b.getRemoteCandidate().getTransportAddress());
    }

    private static TransportAddress getBaseAddress(CandidatePair pair)
    {
        LocalCandidate local = pair.getLocalCandidate();
        LocalCandidate base = local.getBase();
        return (base != null ? base : local).getTransportAddress();
    }

    /**
     * Returns the first {@link CandidatePair} of this component which was nominated, or {@code null} if none has
     * been. For the controlling agent that is the pair which it nominated, whether or not the nomination has been
     * confirmed yet (and so before a pair is selected). For the controlled agent it is the first pair for which the
     * nomination by the remote agent was confirmed. The value is kept across a change of role, so for an agent
     * which has changed role it can be a pair nominated in its previous role.
     * <p>
     * Once this is set it does not change, and the controlling agent does not nominate another pair for this
     * component, even if the connectivity check for the nominated pair fails.
     * <p>
     * This is not necessarily the pair returned by {@link #getSelectedPair()}, nor the same object when the two are
     * equal. For the controlling agent the selected pair is the valid pair built from the response to the nominating
     * check. That is the nominated pair itself only if the nominated pair is in the check list and the mapped address
     * of the response is the address of its local candidate; otherwise it is another instance (which is the case for
     * any pair with a server or peer reflexive local candidate). After a change of role the selected pair can also be
     * a pair which the remote agent nominated.
     *
     * @return the first pair of this component which was nominated, or {@code null}.
     */
    public CandidatePair getNominatedPair()
    {
        return nominatedPair.get();
    }

    /**
     * Records {@code pair}, a pair of this component which has been nominated, as the nominated pair of this
     * component, unless one has been recorded already. Called by {@link CandidatePair#nominate()}.
     *
     * @param pair the pair which has been nominated.
     */
    void pairNominated(CandidatePair pair)
    {
        nominatedPair.compareAndSet(null, pair);
    }

    /**
     * Returns the {@link CandidatePair} selected for use by ICE processing or
     * <tt>null</tt> if no pair has been selected so far or if ICE processing
     * has failed.
     *
     * @return the {@link CandidatePair} selected for use by ICE processing or
     * <tt>null</tt> if no pair has been selected so far or if ICE processing
     * has failed.
     */
    public CandidatePair getSelectedPair()
    {
        return selectedPair;
    }

    /**
     * Returns a human readable name that can be used in debug logs associated
     * with this component.
     *
     * @return "RTP" if the component ID is 1, "RTCP" if the component id is 2
     * and the component id itself otherwise.
     */
    public String getName()
    {
        if (componentID == RTP)
        {
            return "RTP";
        }
        else if (componentID == RTCP)
        {
            return "RTCP";
        }
        else
        {
            return Integer.toString(componentID);
        }
    }

    /**
     * Use builder pattern to allow creation of immutable Component instances,
     * from outside the current package.
     *
     * @param componentID the id of this component.
     * @param mediaStream the {@link IceMediaStream} instance that would be the
     * parent of this component.
     * @return Component
     */
    public static Component build(int componentID, IceMediaStream mediaStream, Logger parentLogger)
    {
        return
            new Component(
                    componentID,
                    mediaStream,
                    KeepAliveStrategy.SELECTED_ONLY,
                    AgentConfig.config.getUseComponentSocket(),
                    parentLogger
            );
    }

    /**
     * @return the single socket for this {@link Component} which should be
     * used for reading and writing data, if the component socket is enabled
     * and {@code null} if it is not enabled.
     * </p>
     * This is for ice4j internal use only! For reading/writing application
     * data, use {@link #getSocket()}.
     */
    public ComponentSocket getComponentSocket()
    {
        return componentSocket;
    }

    /**
     * @return the socket for this {@link Component}, which should be used for
     * reading/writing application data. If the component socket is not enabled,
     * this returns {@code null} and users of the library should use the socket
     * instance from the desired candidate pair instead.
     */
    public MultiplexingDatagramSocket getSocket()
    {
        return socket;
    }

    /**
     * @return an {@link IceSocketWrapper} instance wrapping the socket for this
     * candidate (see {@link #getSocket()}).
     * @deprecated Use {@link #getSocket()} directly. This is only introduced
     * to ease the transition of applications which are already written to use
     * a {@link IceSocketWrapper} instance.
     */
    public IceSocketWrapper getSocketWrapper()
    {
        return socketWrapper;
    }

    /**
     * @return the set of candidate pairs which are to be kept alive.
     */
    Set<CandidatePair> getKeepAlivePairs()
    {
        return keepAlivePairs;
    }

    /**
     * {@inheritDoc}
     * </p>
     * Handles events coming from candidate pairs.
     */
    @Override
    public void propertyChange(PropertyChangeEvent event)
    {
        String propertyName = event.getPropertyName();
        if (!(event.getSource() instanceof CandidatePair))
        {
            return;
        }

        CandidatePair pair = (CandidatePair) event.getSource();
        if (!equals(pair.getParentComponent()))
        {
            // Events are fired by the IceMediaStream, which might have
            // multiple components. Make sure that we only handle events for
            // this component.
            return;
        }

        boolean addToKeepAlive = false;

        // We handle this case in setSelectedPair
        if (keepAliveStrategy == KeepAliveStrategy.SELECTED_ONLY)
            return;

        if (IceMediaStream.PROPERTY_PAIR_STATE_CHANGED.equals(propertyName))
        {
            CandidatePairState newState
                = (CandidatePairState) event.getNewValue();

            if (CandidatePairState.FAILED.equals(newState))
            {
                maybeRemoveFailedKeepAlivePair(pair);
            }
            else if (CandidatePairState.SUCCEEDED.equals(newState))
            {
                // The pair recovered (or succeeded for the first time).
                keepAlivePairsFailedSince.remove(pair);
                addToKeepAlive = wantsKeepAlive(pair);
            }
        }

        if (addToKeepAlive)
        {
            addKeepAlivePair(pair);
        }
    }

    public Logger getLogger()
    {
        return logger;
    }

    /**
     * The candidate pair which {@link #send(byte[], int, int)} last sent on.
     */
    private volatile CandidatePair lastSendPair;

    /**
     * The number of times {@link #lastSendPair} has changed.
     */
    private volatile int sendPairChangeCount = 0;

    /**
     * Synchronizes changes of {@link #lastSendPair} and {@link #sendPairChangeCount}.
     */
    private final Object sendPairSyncRoot = new Object();

    /**
     * Send a packet to the remote side. Uses {@link #findPair(SocketAddress)} to find the right socket and remote
     * address. The pair is determined for every packet (rather than cached), so that we switch to the selected pair
     * as soon as one is selected, even if we had been sending to a different pair before that.
     */
    public void send(byte[] buffer, int offset, int length)
            throws IOException
    {
        send(buffer, offset, length, false);
    }

    /**
     * Send a packet to the remote side, see {@link #send(byte[], int, int)}.
     *
     * @param ect1 whether to send the packet with the ECT(1) marking (RFC 9331). If the socket which the packet is
     * sent on cannot mark packets (see {@link #supportsEct1()}) the packet is sent without the marking, and a
     * warning is logged the first time.
     */
    public void send(byte[] buffer, int offset, int length, boolean ect1)
            throws IOException
    {
        CandidatePair pair = findPair(lastReceivedFrom);
        if (pair == null)
        {
            throw new IOException("No valid pair.");
        }

        AddressAndSocket addressAndSocket = getAddressAndSocket(pair);
        if (addressAndSocket == null)
        {
            throw new IOException("No valid socket.");
        }

        if (pair != lastSendPair)
        {
            synchronized (sendPairSyncRoot)
            {
                if (pair != lastSendPair)
                {
                    lastSendPair = pair;
                    sendPairChangeCount++;
                }
            }
        }

        DatagramPacket p = new DatagramPacket(buffer, offset, length);
        p.setSocketAddress(addressAndSocket.remoteAddress);
        if (ect1)
        {
            addressAndSocket.socket.send(p, true);
        }
        else
        {
            addressAndSocket.socket.send(p);
        }
    }

    /**
     * @return the number of times the candidate pair which {@link #send(byte[], int, int)} sends on has changed,
     * counting the first pair it sent on. An application can compare this with the value it last saw to find out,
     * at little cost, that packets now take a different path.
     */
    public int getSendPairChangeCount()
    {
        return sendPairChangeCount;
    }

    /**
     * @return whether a packet sent now with {@link #send(byte[], int, int, boolean)} can be sent with the ECT(1)
     * marking. This depends on the candidate pair in use, so it can change.
     */
    public boolean supportsEct1()
    {
        CandidatePair pair = findPair(lastReceivedFrom);
        if (pair == null)
        {
            return false;
        }
        AddressAndSocket addressAndSocket = getAddressAndSocket(pair);
        return addressAndSocket != null && addressAndSocket.socket.supportsEct1();
    }

    /**
     * Finds the {@link CandidatePair} to use for sending: the keep-alive pair matching {@code remoteAddress} if
     * {@link AgentConfig#getSendToLastReceivedFromAddress()} is enabled, otherwise the selected pair. If no pair has
     * been selected yet (e.g. we are sending DTLS as soon as the first pair is validated) falls back to a pair from
     * the valid list, which is not necessarily the pair that will eventually be selected.
     */
    private CandidatePair findPair(SocketAddress remoteAddress)
    {
        CandidatePair pair = null;
        if (AgentConfig.config.getSendToLastReceivedFromAddress() && remoteAddress != null)
        {
            for (CandidatePair keepAlivePair : keepAlivePairs)
            {
                if (keepAlivePair.getState() == CandidatePairState.SUCCEEDED
                        && remoteAddress.equals(keepAlivePair.getRemoteCandidate().getTransportAddress()))
                {
                    pair = keepAlivePair;
                    break;
                }
            }
        }
        if (pair == null)
        {
            pair = getSelectedPair();
        }
        if (pair == null)
        {
            logger.debug("No selected pair, will try valid for sending");
            pair = parentStream.getValidPair(this);
        }

        return pair;
    }

    private AddressAndSocket getAddressAndSocket(CandidatePair pair)
    {
        LocalCandidate localCandidate = pair.getLocalCandidate();
        if (localCandidate != null && localCandidate.getBase() != null)
        {
            localCandidate = localCandidate.getBase();
        }
        SocketAddress remoteAddress = pair.getRemoteCandidate().getTransportAddress();
        IceSocketWrapper socket
                = localCandidate == null ? null : localCandidate.getCandidateIceSocketWrapper(remoteAddress);

        if (socket == null)
        {
            return null;
        }
        return new AddressAndSocket(remoteAddress, socket);
    }

    /**
     * Handle a buffer that was received from one of the sockets and should be forwarded to the application.
     */
    @Override
    public void handleBuffer(@NotNull Buffer buffer)
    {
        BufferHandler bufferCallback = this.bufferCallback;

        if (bufferCallback == null)
        {
            logger.warn(
                    "The push API is used while no buffer callback has been set, dropping a packet (use-push-api="
                            + AbstractUdpListener.USE_PUSH_API + ").");
            BufferPool.returnBuffer.invoke(buffer);
            return;
        }

        try
        {
            lastReceivedFrom = buffer.getRemoteAddress();
            bufferCallback.handleBuffer(buffer);
        }
        catch (Exception e)
        {
            logger.warn("Buffer handling failed", e);
            BufferPool.returnBuffer.invoke(buffer);
        }
    }

    /**
     * Set the external callback to be used for the push API.
     * @param bufferCallback the external callback
     */
    public void setBufferCallback(BufferHandler bufferCallback)
    {
        this.bufferCallback = bufferCallback;
    }

    private static class AddressAndSocket
    {
        private final SocketAddress remoteAddress;
        private final IceSocketWrapper socket;

        private AddressAndSocket(SocketAddress remoteAddress, IceSocketWrapper socket)
        {
            this.remoteAddress = remoteAddress;
            this.socket = socket;
        }
    }
}
