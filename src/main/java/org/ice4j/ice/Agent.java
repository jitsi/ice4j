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

import org.ice4j.*;
import org.ice4j.ice.harvest.*;
import org.ice4j.stack.*;
import org.ice4j.util.PeriodicRunnable;
import org.jitsi.utils.concurrent.*;
import org.jitsi.utils.logging2.Logger;
import org.jitsi.utils.logging2.*;

import java.beans.*;
import java.io.*;
import java.math.*;
import java.net.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.logging.*;

import static org.ice4j.ice.AgentConfig.config;

/**
 * An <tt>Agent</tt> could be described as the main class (i.e. the chef
 * d'orchestre) of an ICE implementation.
 * <p>
 * As defined in RFC 3264, an agent is the protocol implementation involved in
 * the offer/answer exchange. There are two agents involved in an offer/answer
 * exchange.
 * </p>
 * <p>
 * <b>Note</b>: An <tt>Agent</tt> instance should be explicitly prepared for
 * garbage collection by calling {@link #free()} on it if timely freeing of the
 * associated resources is of importance; otherwise, it will wait for the
 * garbage collector to call {@link #finalize()} on it.
 * </p>
 *
 * @author Emil Ivov
 * @author Lyubomir Marinov
 * @author Sebastien Vincent
 * @author Aakash Garg
 * @author Boris Grozev
 */
public class Agent
{
    /**
     * The constant which defines an empty array with element type
     * <tt>PropertyChangeListener</tt> and represents the fact that there are no
     * <tt>IceProcessingState</tt> change listeners added to an <tt>Agent</tt>
     * (using {@link #addStateChangeListener(PropertyChangeListener)}.
     */
    private static final PropertyChangeListener[] NO_STATE_CHANGE_LISTENERS
        = new PropertyChangeListener[0];

    /**
     * The name of the {@link PropertyChangeEvent} that we use to deliver
     * events on changes in the state of ICE processing in this agent.
     */
    public static final String PROPERTY_ICE_PROCESSING_STATE
                                            = "IceProcessingState";

    /**
     *  The ScheduledExecutorService to execute Agent's scheduled tasks
     */
    private static final ScheduledExecutorService agentTasksScheduler
        = ExecutorFactory.createSingleThreadScheduledExecutor(
            "ice4j.Agent-timer-", 60, TimeUnit.SECONDS);

    /**
     *  The ExecutorService to execute Agent's tasks
     */
    private static final ExecutorService agentTasksExecutor
        = Executors.newCachedThreadPool(
            new CustomizableThreadFactory("ice4j.Agent-executor-", true));

    /**
     * Termination task which will be scheduled with timeout
     */
    private final Runnable terminationRunnable = new Runnable()
    {
        @Override
        public void run()
        {
            terminate(IceProcessingState.TERMINATED);
            synchronized (terminationFutureSyncRoot)
            {
                terminationFuture = null;
            }
        }
    };

    /**
     * An instance to schedule STUN checks for selected pair.
     */
    private final StunKeepAliveRunner stunKeepAliveRunner
        = new StunKeepAliveRunner();

    /**
     * The LinkedHashMap used to store the media streams
     * This map preserves the insertion order of the media streams.
     */
    private final Map<String, IceMediaStream> mediaStreams
        = new LinkedHashMap<>();

    /**
     * The candidate harvester that we use to gather candidate on the local
     * machine.
     */
    private final HostCandidateHarvester hostCandidateHarvester
                                                = new HostCandidateHarvester();

    /**
     * A list of additional <tt>CandidateHarvester</tt>s which will be used to
     * harvest candidates synchronously, and previously to harvesting by
     * {@link #harvesters}.
     */
    private final List<CandidateHarvester> hostHarvesters = new LinkedList<>();

    /**
     * The set of harvesters (i.e. STUN, TURN, and others) that the agent should
     * use when gathering candidates for components.
     */
    private final CandidateHarvesterSet harvesters
        = new CandidateHarvesterSet();

    /**
     * Manages statistics about harvesting time.
     */
//    private final HarvestStatistics harvestStats = new HarvestStatistics();

    /**
     * We use the <tt>FoundationsRegistry</tt> to keep track of the foundations
     * we assign within a session (i.e. the entire life time of an
     * <tt>Agent</tt>)
     */
    private final FoundationsRegistry foundationsRegistry
                                          = new FoundationsRegistry();

    /**
     * Our internal nominator implementing several nomination strategies.
     */
    private final DefaultNominator nominator;

    /**
     * The value of <tt>Ta</tt> as specified by the application or <tt>-1</tt>
     * if non was specified and we should calculate one ourselves.
     */
    private long taValue = -1;

    /**
     * The <tt>List</tt> of remote addresses that we have discovered through
     * incoming connectivity checks, before actually receiving a session
     * description from the peer and that may potentially contain peer reflexive
     * addresses. This list is stored only if and while connectivity checks
     * are not running. Once they start, we are able to determine whether the
     * addresses in here are actually peer-reflexive or not, and schedule
     * the necessary triggered checks.
     */
    private final List<CandidatePair> preDiscoveredPairsQueue
        = new LinkedList<>();

    /**
     * The lock that we use while starting connectivity establishment.
     */
    private final Object startLock = new Object();

    /**
     * The user fragment that we should use for the ice-ufrag attribute.
     */
    private final String ufrag;

    /**
     * The password that we should use for the ice-pwd attribute.
     */
    private final String password;

    /**
     * The tie-breaker number is used in connectivity checks to detect and
     * repair the case where both agents believe to have the controlling or the
     * controlled role.
     */
    private long tieBreaker;

    /**
     * Determines whether this agent has a controlling role in an ICE interaction.
     */
    private boolean isControlling = true;

    /**
     * The entity that will be taking care of outgoing connectivity checks.
     */
    private final ConnectivityCheckClient connCheckClient;

    /**
     * The entity that will be taking care of incoming connectivity checks.
     */
    private final ConnectivityCheckServer connCheckServer;

    /**
     * Indicates the state of ICE processing in this <tt>Agent</tt>. An
     * <tt>Agent</tt> is in the Waiting state until it has both sent and
     * received candidate lists and started connectivity establishment. The
     * difference between the Waiting and the Running states is important in
     * cases like determining whether a remote address we've just discovered is
     * peer reflexive or not. If iceStarted is true and we don't know about the
     * address then we should add it to the list of candidates. Otherwise
     * we should wait for the remote party to send their media description
     * before being able to determine.
     */
    private IceProcessingState state = IceProcessingState.WAITING;

    /**
     * Object used to synchronize access to {@link #state}.
     */
    private final Object stateSyncRoot = new Object();

    /**
     * Contains {@link PropertyChangeListener}s registered with this {@link
     * Agent} and following its changes of state.
     */
    private final List<PropertyChangeListener> stateListeners
        = new LinkedList<>();

    /**
     * The <tt>StunStack</tt> used by this <tt>Agent</tt>.
     */
    private StunStack stunStack;

    /**
     * The scheduled task to terminate this <tt>Agent</tt>
     */
    private ScheduledFuture<?> terminationFuture;

    /**
     * The object used to synchronize access to {@link #terminationFuture}.
     */
    private final Object terminationFutureSyncRoot = new Object();

    /**
     * Some protocols, such as XMPP, need to be able to distinguish the separate
     * ICE sessions that occur as a result of ICE restarts, which is why we need
     * to keep track of generations. A generation is an index, starting at 0,
     * that enables the parties to keep track of updates to the candidate
     * throughout the life of the session.
     */
    private int generation = 0;

    /**
     * Determines whether this agent should perform trickling.
     */
    private boolean trickle = false;

    /**
     * Indicates that ICE will be shutdown.
     */
    private boolean shutdown = false;

    /**
     * Indicates that harvesting has been started at least once. Used to warn
     * users who are trying to trickle, that they have already completed a
     * harvest. We may use it to throw an exception at some point if it's ever
     * a problem.
     */
    private boolean harvestingStarted = false;

    /**
     * The indicator which determines whether this <tt>Agent</tt> is to perform
     * consent freshness.
     */
    private boolean performConsentFreshness = false;

    /**
     * The {@link Logger} used by {@link Agent} instances.
     */
    private final Logger logger;

    /**
     * Whether this {@link Agent} should use dynamic ports. Can be overridden via {@link #setUseDynamicPorts(boolean)}.
     */
    private boolean useDynamicPorts = HarvestConfig.config.useDynamicPorts();

    /**
     * Creates an empty <tt>Agent</tt> with no streams, and no address.
     */
    public Agent()
    {
        this(null, null);
    }

    public Agent(Logger parentLogger)
    {
        this(null, parentLogger);
    }

    /**
     * Creates an empty <tt>Agent</tt> with no streams, and no address.
     * @param ufragPrefix an optional prefix to the generated local ICE username
     * fragment.
     */
    public Agent(String ufragPrefix, Logger parentLogger)
    {
        SecureRandom random = new SecureRandom();

        String ufrag = ufragPrefix == null ? "" : ufragPrefix;
        ufrag += new BigInteger(24, random).toString(32);
        ufrag += BigInteger.valueOf(System.currentTimeMillis()).toString(32);
        ufrag = ensureIceAttributeLength(ufrag, /* min */ 4, /* max */ 256);
        this.ufrag = ufrag;
        if (parentLogger != null)
        {

            logger = parentLogger.createChildLogger(
                    this.getClass().getName(),
                    Collections.singletonMap("ufrag", this.ufrag));
        }
        else
        {
            logger = new LoggerImpl(Agent.class.getName(), new LogContext("ufrag", this.ufrag));
        }

        connCheckServer = new ConnectivityCheckServer(this);
        connCheckClient = new ConnectivityCheckClient(
            this, agentTasksScheduler, agentTasksExecutor);

        //add the FINGERPRINT attribute to all messages.
        System.setProperty(StackProperties.ALWAYS_SIGN, "true");

        password
            = ensureIceAttributeLength(
                    new BigInteger(128, random).toString(32),
                    /* min */ 22, /* max */ 256);

        tieBreaker = random.nextLong() & 0x7FFFFFFFFFFFFFFFL;
        nominator = new DefaultNominator(this);

        for (MappingCandidateHarvester harvester
                    : MappingCandidateHarvesters.getHarvesters())
        {
            addCandidateHarvester(harvester);
        }

        logger.debug(() -> "Created a new Agent: " + this.toString() +
            " with ICE controlling role = " + this.isControlling);
    }

    /**
     * Sets the tie breaker value. Note that to this should be set early (before
     * connectivity checks start).
     * @param tieBreakerInput the value to set.
     */
    public void setTieBreaker(long tieBreakerInput)
    {
        tieBreaker = tieBreakerInput;
    }

    /**
     * Creates a new media stream and stores it.
     *
     * @param mediaStreamName the name of the media stream
     *
     * @return the newly created and stored <tt>IceMediaStream</tt>
     */
    public IceMediaStream createMediaStream(String mediaStreamName)
    {
        logger.debug(() -> "Create media stream for " + mediaStreamName);

        IceMediaStream mediaStream
            = new IceMediaStream(Agent.this, mediaStreamName);

        synchronized (mediaStreams)
        {
            mediaStreams.put(mediaStreamName, mediaStream);
        }

        // Since we add a new stream, we must wait to add the component and the
        // remote candidates before starting to "RUN" this Agent.
        // This is useful if this Agent is already in COMPLETED state
        // (isStarted() == true) due to a previous successful ICE procedure:
        // this way incoming connectivity checks are registered in the
        // preDiscoveredPairsQueue until this Agent is in RUNNING state.
        this.setState(IceProcessingState.WAITING);

        return mediaStream;
    }

    /**
     * Creates a new {@link Component} for the specified <tt>stream</tt> and
     * allocates potentially all local candidates that should belong to it.
     *
     * @param stream the {@link IceMediaStream} that the new {@link Component}
     * should belong to.
     * @param preferredPort the port number that should be tried first when
     * binding local <tt>Candidate</tt> sockets for this <tt>Component</tt>.
     * @param minPort the port number where we should first try to bind before
     * moving to the next one (i.e. <tt>minPort + 1</tt>)
     * @param maxPort the maximum port number where we should try binding
     * before giving up and throwing an exception.
     *
     * @return the newly created {@link Component} and with a list containing
     * all and only local candidates.
     *
     * @throws IllegalArgumentException if either <tt>minPort</tt> or
     * <tt>maxPort</tt> is not a valid port number or if <tt>minPort &gt;
     * maxPort</tt>, or if <tt>transport</tt> is not currently supported.
     * @throws IOException if an error occurs while the underlying resolver lib
     * is using sockets.
     * @throws BindException if we couldn't find a free port between
     * <tt>minPort</tt> and <tt>maxPort</tt> before reaching the maximum allowed
     * number of retries.
     */
    public Component createComponent(
            IceMediaStream stream,
            int preferredPort,
            int minPort,
            int maxPort)
        throws IllegalArgumentException,
               IOException,
                BindException
    {
        return createComponent(
                stream,
                preferredPort, minPort, maxPort,
                KeepAliveStrategy.SELECTED_ONLY,
                config.getUseComponentSocket());
    }

    /**
     * Creates a new {@link Component} for the specified <tt>stream</tt> and
     * allocates potentially all local candidates that should belong to it.
     *
     * @param stream the {@link IceMediaStream} that the new {@link Component}
     * should belong to.
     * @param preferredPort the port number that should be tried first when
     * binding local <tt>Candidate</tt> sockets for this <tt>Component</tt>.
     * @param minPort the port number where we should first try to bind before
     * moving to the next one (i.e. <tt>minPort + 1</tt>)
     * @param maxPort the maximum port number where we should try binding
     * before giving up and throwing an exception.
     * @param keepAliveStrategy the keep-alive strategy, which dictates which
     * candidates pairs are going to be kept alive.
     *
     * @return the newly created {@link Component} and with a list containing
     * all and only local candidates.
     *
     * @throws IllegalArgumentException if either <tt>minPort</tt> or
     * <tt>maxPort</tt> is not a valid port number or if <tt>minPort &gt;
     * maxPort</tt>, or if <tt>transport</tt> is not currently supported.
     * @throws IOException if an error occurs while the underlying resolver lib
     * is using sockets.
     * @throws BindException if we couldn't find a free port between
     * <tt>minPort</tt> and <tt>maxPort</tt> before reaching the maximum allowed
     * number of retries.
     */
    public Component createComponent(
        IceMediaStream stream,
        int preferredPort,
        int minPort,
        int maxPort,
        KeepAliveStrategy keepAliveStrategy)
        throws IllegalArgumentException,
               IOException,
               BindException
    {
        return createComponent(
            stream,
            preferredPort,
            minPort,
            maxPort,
            keepAliveStrategy,
            true);
    }

    /**
     * Creates a new {@link Component} for the specified <tt>stream</tt> and
     * allocates potentially all local candidates that should belong to it.
     *
     * If 0, 0, 0 are specified for preferred, min and max port, an ephemeral port will be used instead.
     *
     * @param stream the {@link IceMediaStream} that the new {@link Component}
     * should belong to.
     * @param preferredPort the port number that should be tried first when
     * binding local <tt>Candidate</tt> sockets for this <tt>Component</tt>.
     * @param minPort the port number where we should first try to bind before
     * moving to the next one (i.e. <tt>minPort + 1</tt>)
     * @param maxPort the maximum port number where we should try binding
     * before giving up and throwing an exception.
     * @param keepAliveStrategy the keep-alive strategy, which dictates which
     * candidates pairs are going to be kept alive.
     * @param useComponentSocket whether to use the component socket mode (in
     * which case the socket is available through the {@link Component} directly),
     * or not (in which case the socket is available through the selected
     * {@link CandidatePair}).
     *
     * @return the newly created {@link Component} and with a list containing
     * all and only local candidates.
     *
     * @throws IllegalArgumentException if either <tt>minPort</tt> or
     * <tt>maxPort</tt> is not a valid port number or if <tt>minPort &gt;
     * maxPort</tt>, or if <tt>transport</tt> is not currently supported.
     * @throws IOException if an error occurs while the underlying resolver lib
     * is using sockets.
     * @throws BindException if we couldn't find a free port between
     * <tt>minPort</tt> and <tt>maxPort</tt> before reaching the maximum allowed
     * number of retries.
     */
    public Component createComponent(
        IceMediaStream stream,
        int preferredPort,
        int minPort,
        int maxPort,
        KeepAliveStrategy keepAliveStrategy,
        boolean useComponentSocket)
        throws IllegalArgumentException,
               IOException,
               BindException
    {
        Component component = stream.createComponent(keepAliveStrategy, useComponentSocket);

        gatherCandidates(component, preferredPort, minPort, maxPort);

        /*
         * Lyubomir: After we've gathered the LocalCandidate for a Component and
         * before we've made them available to the caller, we have to make sure
         * that the ConnectivityCheckServer is started. If there's been a
         * previous connectivity establishment which has completed, it has
         * stopped the ConnectivityCheckServer. If the ConnectivityCheckServer is
         * not started after we've made the gathered LocalCandidates available
         * to the caller, the caller may send them and a connectivity check may
         * arrive from the remote Agent.
         */
        connCheckServer.start();

        return component;
    }

    /**
     * Creates a new {@link Component} for the specified {@code stream} and allocates potentially all local
     * candidates that should belong to it.
     *
     * If dynamic ports are enabled, an ephemeral port will be used.
     *
     * @param stream the {@link IceMediaStream} that the new {@link Component} should belong to.
     * @param keepAliveStrategy the keep-alive strategy, which dictates which
     * candidates pairs are going to be kept alive.
     * @param useComponentSocket whether to use the component socket mode (in
     * which case the socket is available through the {@link Component} directly),
     * or not (in which case the socket is available through the selected {@link CandidatePair}).
     *
     * @return the newly created {@link Component} and with a list containing all and only local candidates.
     * @throws IOException if an error occurs while the underlying resolver lib is using sockets.
     */
    public Component createComponent(
            IceMediaStream stream,
            KeepAliveStrategy keepAliveStrategy,
            boolean useComponentSocket)
            throws IllegalArgumentException, IOException
    {
        return createComponent(stream, 0, 0, 0, keepAliveStrategy, useComponentSocket);
    }

    /**
     * Initializes a new {@link CandidatePair} instance from a
     * {@link LocalCandidate} and a {@link RemoteCandidate}. The method
     * represents a {@code CandidatePair} factory and is preferable to
     * explicitly calling the {@code CandidatePair} constructor because it
     * allows this {@code Agent} to easily track the initialization of its
     * {@code CandidatePair}s.
     *
     * @param local the {@code LocalCandidate} to initialize the new instance
     * with
     * @param remote the {@code RemoteCandidate} to initialize the new instance
     * with
     * @return a new {@code CandidatePair} instance initializes with
     * {@code local} and {@code remote}
     */
    protected CandidatePair createCandidatePair(
            LocalCandidate local,
            RemoteCandidate remote)
    {
        return new CandidatePair(local, remote);
    }

    /**
     * Sets the flag for whether this {@link Agent} instance should use dynamic ports.
     */
    public void setUseDynamicPorts(boolean value)
    {
        useDynamicPorts = value;
    }

    /**
     * Uses all <tt>CandidateHarvester</tt>s currently registered with this
     * <tt>Agent</tt> to obtain whatever addresses they can discover.
     * <p>
     * Not that the method would only use existing harvesters so make sure
     * you've registered all harvesters that you would want to use before
     * calling it.
     * </p>
     * If 0, 0, 0 are specified for preferred, min and max port, an ephemeral port will be used instead.
     *
     * @param component the <tt>Component</tt> that we'd like to gather
     * candidates for.
     * @param preferredPort the port number that should be tried first when
     * binding local <tt>Candidate</tt> sockets for this <tt>Component</tt>.
     * @param minPort the port number where we should first try to bind before
     * moving to the next one (i.e. <tt>minPort + 1</tt>)
     * @param maxPort the maximum port number where we should try binding
     * before giving up and throwing an exception.
     *
     * @throws IllegalArgumentException if either <tt>minPort</tt> or
     * <tt>maxPort</tt> is not a valid port number or if <tt>minPort &gt;
     * maxPort</tt>.
     * @throws IOException if an error occurs while the underlying resolver lib
     * is gathering candidates and we end up without even a single one.
     */
    private void gatherCandidates( Component      component,
                                   int            preferredPort,
                                   int            minPort,
                                   int            maxPort)
        throws IllegalArgumentException,
               IOException
    {
        logger.info("Gathering candidates for component " +
                component.toShortString() +".");

        if (useDynamicPorts)
        {
            hostCandidateHarvester.harvest(component, preferredPort, minPort, maxPort, Transport.UDP);
        }
        else
        {
            if (hostHarvesters.isEmpty())
                logger.warn("No host harvesters available!");
        }

        for (CandidateHarvester harvester : hostHarvesters)
        {
            harvester.harvest(component);
        }

        if (component.getLocalCandidateCount() == 0)
            logger.warn("Failed to gather any host candidates!");

        //in case we are not trickling, apply other harvesters here
        if (!isTrickling())
        {
            harvestingStarted = true; //raise a flag to warn on a second call.
            harvesters.harvest(component);
        }

        logger.debug(() -> "Candidate count in first harvest: " +
            component.getLocalCandidateCount());

        // Emil: Because of trickle, we now assign foundations, compute
        // priorities, and eliminate redundancies while adding candidates on a
        // component. This means that we no longer need to do it here, where we
        // did before.
        //computeFoundations(component);
        //component.prioritizeCandidates();
        //component.eliminateRedundantCandidates();

        //select the candidate to put in the media line.
        component.selectDefaultCandidate();
    }

    /**
     * Starts an asynchronous(?) harvest across all components and reports newly
     * discovered candidates to <tt>trickleCallback</tt>.
     *
     * @param trickleCallback the callback that will be notified for all newly
     * discovered candidates.
     *
     * @throws IllegalStateException if we try calling this method without being
     * in a trickling state.
     */
    public void startCandidateTrickle(TrickleCallback trickleCallback)
        throws IllegalStateException
    {
        if (!isTrickling())
        {
            throw new IllegalStateException(
                "Trying to start trickling without enabling it on the agent!");
        }

        if (harvestingStarted)
        {
            logger.warn(
                "Hmmm ... why are you harvesting twice? You shouldn't be!");
        }

        //create a list of components and start harvesting
        List<Component> components = new LinkedList<>();

        for (IceMediaStream stream : getStreams())
        {
            components.addAll(stream.getComponents());
        }

        harvesters.harvest(components, trickleCallback);

        //tell the tricklers that we are done (the WebRTC way, with null):
        trickleCallback.onIceCandidates(null);
    }

    /**
     * Initializes all stream check lists and begins the checks.
     */
    public void startConnectivityEstablishment()
    {
        synchronized(startLock)
        {
            logger.info("Start ICE connectivity establishment.");
            shutdown = false;
            pruneNonMatchedStreams();

            try
            {
                initCheckLists();
            }
            catch(ArithmeticException e)
            {
                setState(IceProcessingState.FAILED);
                return;
            }

            //change state before we actually send checks so that we don't
            //miss responses and hence the possibility to nominate a pair.
            setState(IceProcessingState.RUNNING);

            //if we have received connectivity checks before RUNNING state,
            //trigger a check for those candidate pairs.
            if (this.preDiscoveredPairsQueue.size() > 0)
            {
                logger.debug("Trigger checks for pairs that were received before running state");

                for (CandidatePair cp : preDiscoveredPairsQueue)
                {
                    triggerCheck(cp);
                }

                preDiscoveredPairsQueue.clear();
            }

            connCheckClient.startChecks();
        }
    }

    /**
     * <tt>Free()</tt>s and removes from this agent components or entire streams
     * if they do not contain remote candidates. A possible reason for this
     * could be the fact that the remote party canceled some of the streams or
     * that it is using rtcp-mux or bundle.
     */
    private void pruneNonMatchedStreams()
    {
        // The previous behavior allows users of ice4j to run an Agent with
        // remote candidates for only some of the streams/components, in which
        // case the component without remote candidates are removed here, and
        // so they do not cause an ICE failure if they fail to connect.
        // In order to allow operation without remote candidates, we only prune
        // if we detect that there is at least one component with some remote
        // candidates.
        boolean prune = false;
        for (IceMediaStream stream : getStreams())
        {
            for (Component component : stream.getComponents())
            {
                if (component.getRemoteCandidateCount() > 0)
                    prune = true;
                if (prune)
                    break;
            }
        }

        if (prune)
        {
            for (IceMediaStream stream : getStreams())
            {
                for (Component component : stream.getComponents())
                {
                    if (component.getRemoteCandidateCount() == 0)
                        stream.removeComponent(component);
                }

                if (stream.getComponentCount() == 0)
                    removeStream(stream);
            }
        }
    }

    /**
     * Indicates whether this {@link Agent} is currently in the process of
     * running connectivity checks and establishing connectivity. Connectivity
     * establishment is considered to have started after both {@link Agent}s
     * have exchanged their media descriptions. Determining whether the actual
     * process has started is important, for example, when determining whether
     * a remote address we've just discovered is peer reflexive or not.
     * If ICE has started and we don't know about the address then we should
     * add it to the list of candidates. Otherwise we should hold to it until
     * it does and check later.
     * <p>
     * Note that an {@link Agent} would be ready to and will send responses to
     * connectivity checks as soon as it streams get created, which is well
     * before we actually start the checks.
     *
     * @return <tt>true</tt> after media descriptions have been exchanged both
     * ways and connectivity checks have started (regardless of their current
     * state) and <tt>false</tt> otherwise.
     */
    public boolean isStarted()
    {
        return state != IceProcessingState.WAITING
            && state != IceProcessingState.COMPLETED
            && state != IceProcessingState.TERMINATED;
    }

    /**
     * Indicates whether this {@link Agent} has finished ICE processing.
     *
     * @return <tt>true</tt> if ICE processing is in the {@link
     * IceProcessingState#FAILED}, {@link IceProcessingState#COMPLETED} or
     * {@link IceProcessingState#TERMINATED} and <tt>false</tt> otherwise.
     */
    public boolean isOver()
    {
        IceProcessingState state = getState();

        return (state != null) && state.isOver();
    }

    /**
     * Returns the state of ICE processing for this <tt>Agent</tt>.
     *
     * @return the state of ICE processing for this <tt>Agent</tt>.
     */
    public IceProcessingState getState()
    {
        return state;
    }

    /**
     * Adds <tt>l</tt> to the list of listeners tracking changes of the
     * {@link IceProcessingState} of this <tt>Agent</tt>
     *
     * @param l the listener to register.
     */
    public void addStateChangeListener(PropertyChangeListener l)
    {
        synchronized (stateListeners)
        {
            if (!stateListeners.contains(l))
                stateListeners.add(l);
        }
    }

    /**
     * Removes <tt>l</tt> from the list of listeners tracking changes of the
     * {@link IceProcessingState} of this <tt>Agent</tt>
     *
     * @param l the listener to remove.
     */
    public void removeStateChangeListener(PropertyChangeListener l)
    {
        synchronized (stateListeners)
        {
            stateListeners.remove(l);
        }
    }

    /**
     * Creates a new {@link PropertyChangeEvent} and delivers it to all
     * currently registered state listeners.
     *
     * @param oldState the {@link IceProcessingState} we had before the change
     * @param newState the {@link IceProcessingState} we had after the change
     */
    private void fireStateChange(IceProcessingState oldState,
                                 IceProcessingState newState)
    {
        PropertyChangeListener[] stateListenersCopy;

        synchronized (stateListeners)
        {
            stateListenersCopy
                = stateListeners.toArray(NO_STATE_CHANGE_LISTENERS);
        }

        if (stateListenersCopy.length != 0)
        {
            PropertyChangeEvent evt
                = new PropertyChangeEvent(
                        this,
                        PROPERTY_ICE_PROCESSING_STATE,
                        oldState, newState);

            for (PropertyChangeListener l : stateListenersCopy)
                l.propertyChange(evt);
        }
    }

    /**
     * Sets the {@link IceProcessingState} of this <tt>Agent</tt> to
     * <tt>newState</tt> and triggers the corresponding change event.
     *
     * @param newState the new state of ICE processing for this <tt>Agent</tt>.
     * @return <tt>true</tt> iff the state of this <tt>Agent</tt> changed as
     * a result of this call.
     */
    private boolean setState(IceProcessingState newState)
    {
        IceProcessingState oldState;
        synchronized (stateSyncRoot)
        {
            oldState = state;
            this.state = newState;
        }

        if (!oldState.equals(newState))
        {
            logger.info("ICE state changed from " + oldState + " to "
                            + newState + ".");
            fireStateChange(oldState, newState);

            return true;
        }

        return false;
    }

    /**
     * Creates, initializes and orders the list of candidate pairs that would
     * be used for the connectivity checks for all components in this stream.
     */
    protected void initCheckLists()
    {
        // First init the check list.
        List<IceMediaStream> streams = getStreamsWithPendingConnectivityEstablishment();
        int streamCount = streams.size();

        if (streamCount > 0)
        {
            int maxCheckListSizePerStream = config.getMaxCheckListSize() / streamCount;

            for (IceMediaStream stream : streams)
            {
                logger.debug("Init checklist for stream " + stream.getName());
                stream.setMaxCheckListSize(maxCheckListSizePerStream);
                stream.initCheckList();
            }

            // Init the states of the first media stream as per 5245
            streams.get(0).getCheckList().computeInitialCheckListPairStates();
        }
    }

    /**
     * Computes and sets the foundations foundation for all <tt>Candidate</tt>s
     * currently found in <tt>component</tt>.
     *
     * @param component the component whose candidate foundations we'd like to
     * compute and assign.
     */
//    private void computeFoundations(Component component)
//    {
//        for (Candidate<?> localCandidate : component.getLocalCandidates())
//            foundationsRegistry.assignFoundation(localCandidate);
//    }

    /**
     * Adds <tt>harvester</tt> to the list of harvesters that this agent will
     * use when gathering <tt>Candidate</tt>s.
     *
     * @param harvester a <tt>CandidateHarvester</tt> that this agent should use
     * when gathering candidates.
     */
    public void addCandidateHarvester(CandidateHarvester harvester)
    {
        if (harvester.isHostHarvester())
            hostHarvesters.add(harvester);
        else
            harvesters.add(harvester);
    }

    /**
     * Returns the set of harvesters currently in use by this agent.
     *
     * @return the set of harvesters currently in use by this agent.
     */
    public CandidateHarvesterSet getHarvesters()
    {
        return harvesters;
    }

    /**
     * Returns that user name that should be advertised in session descriptions
     * containing ICE data from this agent.
     *
     * @return that user name that should be advertised in session descriptions
     * containing ICE data from this agent.
     */
    public String getLocalUfrag()
    {
        return ufrag;
    }

    /**
     * Returns that password that should be advertised in session descriptions
     * containing ICE data from this agent.
     *
     * @return that password that should be advertised in session descriptions
     * containing ICE data from this agent.
     */
    public String getLocalPassword()
    {
        return password;
    }

    /**
     * Returns the user name that this <tt>Agent</tt> should use in connectivity
     * checks for outgoing Binding Requests. According to RFC 5245, a Binding
     * Request serving as a connectivity check MUST utilize the STUN short term
     * credential mechanism. The username for the credential is formed by
     * concatenating the username fragment provided by the peer with the
     * username fragment of the agent sending the request, separated by a
     * colon (":").  The password is equal to the password provided by the peer.
     * For example, consider the case where agent L is the offerer, and agent R
     * is the answerer.  Agent L included a username fragment of LFRAG for its
     * candidates, and a password of LPASS.  Agent R provided a username
     * fragment of RFRAG and a password of RPASS.  A connectivity check from L
     * to R (and its response of course) utilize the username RFRAG:LFRAG and a
     * password of RPASS.  A connectivity check from R to L (and its response)
     * utilize the username LFRAG:RFRAG and a password of LPASS.
     *
     * @param media media name that we want to generate local username for.
     * @return a user name that this <tt>Agent</tt> can use in connectivity
     * check for outgoing Binding Requests.
     */
    public String generateLocalUserName(String media)
    {
        IceMediaStream stream = getStream(media);
        String ret;

        if (stream == null)
        {
            ret = null;
            logger.warn(
                    "Agent contains no IceMediaStream with name " + media
                        + "!");
        }
        else
        {
            String remoteUfrag = stream.getRemoteUfrag();

            if (remoteUfrag == null)
            {
                ret = null;
                logger.warn(
                        "Remote ufrag of IceMediaStream with name " + media
                            + " is null!");
            }
            else
            {
                ret = remoteUfrag + ":" + getLocalUfrag();
            }
        }
        return ret;
    }

    /**
     * Returns the user name that we should expect a peer <tt>Agent</tt> to use
     * in connectivity checks for Binding Requests its sending our way.
     * According to RFC 5245, a Binding Request serving as a connectivity check
     * MUST utilize the STUN short term credential mechanism. The username for
     * the credential is formed by concatenating the username fragment provided
     * by the peer with the username fragment of the agent sending the request,
     * separated by a colon (":").  The password is equal to the password
     * provided by the peer. For example, consider the case where agent
     * L is the offerer, and agent R is the answerer.  Agent L
     * included a username fragment of LFRAG for its candidates,
     * and a password of LPASS.  Agent R provided a username fragment
     * of RFRAG and a password of RPASS.  A connectivity check from L
     * to R (and its response of course) utilize the username RFRAG:LFRAG and a
     * password of RPASS.  A connectivity check from R to L (and its response)
     * utilize the username LFRAG:RFRAG and a password of LPASS.
     *
     * @param media media name that we want to generate local username for.
     * @return a user name that a peer <tt>Agent</tt> would use in connectivity
     * check for outgoing Binding Requests.
     */
    public String generateRemoteUserName(String media)
    {
        IceMediaStream stream = getStream(media);

        return
            (stream == null)
                ? null
                : (getLocalUfrag() + ":" + stream.getRemoteUfrag());
    }

    /**
     * Returns the user name that this <tt>Agent</tt> should use in connectivity
     * checks for outgoing Binding Requests in a Google Talk session.
     *
     * @param remoteCandidate remote candidate
     * @param localCandidate local candidate
     * @return a user name that this <tt>Agent</tt> can use in connectivity
     * check for outgoing Binding Requests.
     */
    public String generateLocalUserName(RemoteCandidate remoteCandidate,
            LocalCandidate localCandidate)
    {
        return generateUserName(remoteCandidate, localCandidate);
    }

    /**
     * Returns the user name that we should expect a peer <tt>Agent</tt> to use
     * in connectivity checks for Binding Requests its sending our way in a
     * Google Talk session.
     *
     * @param remoteCandidate remote candidate
     * @param localCandidate local candidate
     * @return a user name that a peer <tt>Agent</tt> would use in connectivity
     * check for outgoing Binding Requests.
     */
    public String generateRemoteUserName(RemoteCandidate remoteCandidate,
            LocalCandidate localCandidate)
    {
        return generateUserName(localCandidate, remoteCandidate);
    }

    /**
     * Returns the user name that we should expect a peer <tt>Agent</tt> to use
     * in connectivity checks for Binding Requests its sending our way in a
     * Google Talk session.
     *
     * @param candidate1 The first candidate of a candidatePair.
     * @param candidate2 The second candidate of a candidatePair.
     * @return a user name that a peer <tt>Agent</tt> would use in connectivity
     * check for outgoing Binding Requests.
     */
    private String generateUserName(
            Candidate<?> candidate1,
            Candidate<?> candidate2)
    {
        /*
         * FIXME Are the invocations of Candidate.getUfrag() necessary for their
         * side effects alone? For example, to make sure that neither of the
         * Candidates is null?
         */
        candidate1.getUfrag();
        candidate2.getUfrag();

        return null;
    }

    /**
     * Returns the {@link FoundationsRegistry} this agent is using to assign
     * candidate foundations. We use the <tt>FoundationsRegistry</tt> to keep
     * track of the foundations we assign within a session (i.e. the entire life
     * time of an <tt>Agent</tt>)
     * @return the {@link FoundationsRegistry} of this agent
     */
    public final FoundationsRegistry getFoundationsRegistry()
    {
        return foundationsRegistry;
    }

    /**
     * Returns the <tt>IceMediaStream</tt> with the specified <tt>name</tt> or
     * <tt>null</tt> if no such stream has been registered with this
     * <tt>Agent</tt> yet.
     *
     * @param name the name of the stream that we'd like to obtain a reference
     * to.
     *
     * @return the <tt>IceMediaStream</tt> with the specified <tt>name</tt> or
     * <tt>null</tt> if no such stream has been registered with this
     * <tt>Agent</tt> yet.
     */
    public IceMediaStream getStream(String name)
    {
        synchronized(mediaStreams)
        {
            return mediaStreams.get(name);
        }
    }

    /**
     * Returns a <tt>List</tt> containing the names of all currently registered
     * media streams.
     *
     * @return a <tt>List</tt> containing the names of all currently registered
     * media streams.
     */
    public List<String> getStreamNames()
    {
        synchronized(mediaStreams)
        {
            return new LinkedList<>(mediaStreams.keySet());
        }
    }

    /**
     * Returns a <tt>List</tt> containing all <tt>IceMediaStream</tt>s currently
     * registered with this agent.
     *
     * @return a <tt>List</tt> containing all <tt>IceMediaStream</tt>s currently
     * registered with this agent.
     */
    public List<IceMediaStream> getStreams()
    {
        synchronized(mediaStreams)
        {
            return new LinkedList<>(mediaStreams.values());
        }
    }

    /**
     * Returns the number of <tt>IceMediaStream</tt>s currently registered with
     * this agent.
     *
     * @return  the number of <tt>IceMediaStream</tt>s currently registered with
     * this agent.
     *
     */
    public int getStreamCount()
    {
        synchronized(mediaStreams)
        {
            return mediaStreams.size();
        }
    }

    /**
     * Gets the <tt>IceMediaStream</tt>s registered with this <tt>Agent</tt> for
     * which connectivity establishment is pending. For example, after a set of
     * <tt>IceMediaStream</tt>s is registered with this <tt>Agent</tt>,
     * connectivity establishment completes for them and then a new set of
     * <tt>IceMediaStream</tt>s is registered with this <tt>Agent</tt>, the
     * <tt>IceMediaStream</tt>s with pending connectivity establishment are
     * those from the second set.
     *
     * @return a <tt>List</tt> of the <tt>IceMediaStream</tt>s registered with
     * this <tt>Agent</tt> for which connectivity is pending.
     */
    List<IceMediaStream> getStreamsWithPendingConnectivityEstablishment()
    {
        /*
         * Lyubomir: We want to support establishing connectivity for streams
         * which have been created after connectivity has been established for
         * previously created streams. That is why we will remove the streams
         * which have their connectivity checks completed or failed i.e. these
         * streams have been handled by a previous connectivity establishment.
         */
        List<IceMediaStream> streams = getStreams();
        Iterator<IceMediaStream> streamIter = streams.iterator();

        while (streamIter.hasNext())
        {
            IceMediaStream stream = streamIter.next();
            CheckList checkList = stream.getCheckList();
            CheckListState checkListState = checkList.getState();

            if (CheckListState.COMPLETED.equals(checkListState)
                    || CheckListState.FAILED.equals(checkListState))
                streamIter.remove();
        }
        return streams;
    }

    /**
     * Gets the <tt>StunStack</tt> used by this <tt>Agent</tt>.
     *
     * @return the <tt>StunStack</tt> used by this <tt>Agent</tt>
     */
    public synchronized StunStack getStunStack()
    {
        if (stunStack == null)
            stunStack = new StunStack();
        return stunStack;
    }
    
    /**
     * Sets the <tt>StunStack</tt> used by this <tt>Agent</tt>.
     * 
     * @param stunStack the stunStack to be used by this Agent.
     * 
     */
    public void setStunStack(StunStack stunStack)
    {
        this.stunStack = stunStack;
    }

    /**
     * Returns the number of {@link CheckList}s that are currently active.
     *
     * @return the number of {@link CheckList}s that are currently active.
     *
     */
    protected int getActiveCheckListCount()
    {
        synchronized(mediaStreams)
        {
            int i=0;
            Collection<IceMediaStream> streams = mediaStreams.values();

            for (IceMediaStream stream : streams)
            {
                if (stream.getCheckList().isActive())
                    i++;
            }

            return i;
        }
    }

    /**
     * Returns a <tt>String</tt> representation of this agent.
     *
     * @return a <tt>String</tt> representation of this agent.
     */
    @Override
    public String toString()
    {
        StringBuilder buff = new StringBuilder("ICE Agent (stream-count=");

        buff.append(getStreamCount());
        buff.append(" ice-pwd:").append(getLocalPassword());
        buff.append(" ice-ufrag:").append(getLocalUfrag());
        buff.append(" tie-breaker:").append(getTieBreaker());
        buff.append("):\n");

        for (IceMediaStream stream : getStreams())
        {
            buff.append(stream).append("\n");
        }

        return buff.toString();
    }

    /**
     * Returns this agent's tie-breaker number. The tie-breaker number is used
     * in connectivity checks to detect and repair the case where both agents
     * believe to have the controlling or the controlled role.
     *
     * @return  this agent's tie-breaker number
     */
    public long getTieBreaker()
    {
        return tieBreaker;
    }

    /**
     * Specifies whether this agent has the controlling role in an ICE exchange.
     *
     * @param isControlling <tt>true</tt> if this is to be the controlling
     * <tt>Agent</tt> and <tt>false</tt> otherwise.
     */
    public void setControlling(boolean isControlling)
    {
        if (this.isControlling != isControlling)
        {
            this.logger.info(() -> "Changing agent " + this.toString() +
                " role from controlling = " + this.isControlling +
                " to controlling = " + isControlling);
        }

        this.isControlling = isControlling;

        //in case we have already initialized our check lists we'd need to
        //recompute pair priorities.
        for (IceMediaStream stream : getStreams())
        {
            CheckList list = stream.getCheckList();

            if (list != null)
            {
                list.recomputePairPriorities();
            }
        }
    }

    /**
     * Removes <tt>stream</tt> and all its child <tt>Component</tt>s and
     * <tt>Candidate</tt>s from the this agent and releases all resources that
     * they had allocated (like sockets for example)
     *
     * @param stream the <tt>Component</tt> we'd like to remove and free.
     */
    public void removeStream(IceMediaStream stream)
    {
        synchronized (mediaStreams)
        {
            mediaStreams.remove(stream.getName());
        }
        /*
         * XXX The invocation of IceMediaStream#free() on stream has been moved
         * out of the synchronized block in order to reduce the chances of a
         * deadlock. There was no obvious reason why it should stay in the
         * synchronized block at the time of the modification.
         */
        stream.free();
    }

    /**
     * Determines whether this agent has the controlling role in an ICE
     * exchange.
     *
     * @return <tt>true</tt> if this is to be the controlling <tt>Agent</tt>
     * and <tt>false</tt> otherwise.
     */
    public boolean isControlling()
    {
        return isControlling;
    }

    /**
     * Returns the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't.
     *
     * @param address the {@link TransportAddress} we are looking for.
     *
     * @return the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't.
     */
    public LocalCandidate findLocalCandidate(TransportAddress address)
    {
        return findLocalCandidate(address, null);
    }

    /**
     * Returns the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't. If {@code base} is also specified,
     * tries to find a candidate whose base matches {@code base}.
     *
     * @param address the {@link TransportAddress} we are looking for.
     * @param base an optional base to match.
     *
     * @return the local <tt>LocalCandidate</tt> with the specified
     * <tt>address</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't.
     */
    public LocalCandidate findLocalCandidate(
            TransportAddress address,
            LocalCandidate base)
    {
        // Iterate over a copy, because streams may be added or removed by
        // other threads. The lookups in the streams then run without the
        // lock of the streams map, so that no lock is held while a stream
        // or a component takes its own locks.
        for (IceMediaStream stream : getStreams())
        {
            LocalCandidate localCandidate
                    = stream.findLocalCandidate(address, base);

            if (localCandidate != null)
            {
                return localCandidate;
            }
        }
        return null;
    }

    /**
     * Returns the remote <tt>Candidate</tt> with the specified
     * <tt>remoteAddress</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't.
     *
     * @param remoteAddress the {@link TransportAddress} we are looking for.
     *
     * @return the remote <tt>Candidate</tt> with the specified
     * <tt>remoteAddress</tt> if it belongs to any of this {@link Agent}'s
     * streams or <tt>null</tt> if it doesn't.
     */
    public RemoteCandidate findRemoteCandidate(TransportAddress remoteAddress)
    {
        // Iterate over a copy, because streams may be added or removed by
        // other threads. The lookups in the streams then run without the
        // lock of the streams map, so that no lock is held while a stream
        // or a component takes its own locks.
        for (IceMediaStream stream : getStreams())
        {
            RemoteCandidate cnd = stream.findRemoteCandidate(remoteAddress);

            if (cnd != null)
            {
                return cnd;
            }
        }
        return null;
    }

    /**
     * Returns the {@link CandidatePair} with the specified remote and local
     * addresses or <tt>null</tt> if neither of the {@link CheckList}s in this
     * {@link Agent}'s streams contain such a pair.
     *
     * @param localAddress the local {@link TransportAddress} of the pair we
     * are looking for.
     * @param remoteAddress the remote {@link TransportAddress} of the pair we
     * are looking for.
     *
     * @return the {@link CandidatePair} with the specified remote and local
     * addresses or <tt>null</tt> if neither of the {@link CheckList}s in this
     * {@link Agent}'s streams contain such a pair.
     */
    public CandidatePair findCandidatePair(TransportAddress localAddress,
                                           TransportAddress remoteAddress)
    {
        synchronized(mediaStreams)
        {
            for (IceMediaStream stream : mediaStreams.values())
            {
                CandidatePair pair
                    = stream.findCandidatePair(localAddress, remoteAddress);

                if (pair != null )
                    return pair;
            }
        }
        return null;
    }

    /**
     * Returns the {@link CandidatePair} with the specified remote and local
     * addresses or <tt>null</tt> if neither of the {@link CheckList}s in this
     * {@link Agent}'s streams contain such a pair.
     *
     * @param localUFrag local user fragment
     * @param remoteUFrag remote user fragment
     * @return the {@link CandidatePair} with the specified remote and local
     * addresses or <tt>null</tt> if neither of the {@link CheckList}s in this
     * {@link Agent}'s streams contain such a pair.
     */
    public CandidatePair findCandidatePair(String localUFrag,
                                           String remoteUFrag)
    {
        synchronized(mediaStreams)
        {
            for (IceMediaStream stream : mediaStreams.values())
            {
                CandidatePair pair
                    = stream.findCandidatePair(localUFrag, remoteUFrag);

                if (pair != null )
                    return pair;
            }
        }
        return null;
    }

    /**
     * Notifies the implementation that the {@link ConnectivityCheckServer} has
     * just received a message on <tt>localAddress</tt> originating at
     * <tt>remoteAddress</tt> carrying the specified <tt>priority</tt>. This
     * will cause us to schedule a triggered check for the corresponding
     * remote candidate and potentially to the discovery of a PEER-REFLEXIVE
     * candidate.
     *
     * @param remoteAddress the address that we've just seen, and that is
     * potentially a peer-reflexive address.
     * @param localAddress the address that we were contacted on.
     * @param priority the priority that the remote party assigned to
     * @param remoteUFrag the user fragment that we should be using when and if
     * we decide to send a check to <tt>remoteAddress</tt>.
     * @param localUFrag local user fragment
     * @param useCandidate indicates whether the incoming check
     * {@link org.ice4j.message.Request} contained the USE-CANDIDATE ICE
     * attribute.
     * @return Whether the response to the check should get a success response
     */
    protected boolean incomingCheckReceived(TransportAddress remoteAddress,
                                         TransportAddress localAddress,
                                         long             priority,
                                         String           remoteUFrag,
                                         String           localUFrag,
                                         boolean          useCandidate)
    {
        String ufrag = null;
        LocalCandidate localCandidate = findLocalCandidate(localAddress);

        if (localCandidate == null)
        {
            logger.info("No localAddress for this incoming checks: " +
                    localAddress);
            return false;
        }

        Component parentComponent = localCandidate.getParentComponent();
        RemoteCandidate remoteCandidate
            = new RemoteCandidate(
                remoteAddress,
                parentComponent,
                CandidateType.PEER_REFLEXIVE_CANDIDATE,
                foundationsRegistry.obtainFoundationForPeerReflexiveCandidate(),
                priority,
                // We can not know the related candidate of a remote peer
                // reflexive candidate. We must set it to "null".
                null,
                ufrag);

        CandidatePair triggeredPair
            = createCandidatePair(localCandidate, remoteCandidate);

        logger.debug(() -> "set use-candidate " + useCandidate + " for pair " +
            triggeredPair.toRedactedShortString());
        if (useCandidate)
        {
            triggeredPair.setUseCandidateReceived();
        }

        synchronized(startLock)
        {
            if (state == IceProcessingState.WAITING)
            {
                logger.debug(() -> "Receive STUN checks before our ICE has started");
                //we are not started yet so we'd better wait until we get the
                //remote candidates in case we are holding to a new PR one.
                this.preDiscoveredPairsQueue.add(triggeredPair);
            }
            else if (state == IceProcessingState.FAILED)
            {
                // Failure is permanent, currently.
            }
            else //Running, Connected or Terminated.
            {
                logger.debug(() -> "Received check from "
                    + triggeredPair.toRedactedShortString() + " triggered a check.");

                // We have been started, and have not failed (yet). If this is
                // a new pair, handle it (even if we have already completed).
                return triggerCheck(triggeredPair);
            }
        }
        return true;
    }

    /**
     * Either queues a triggered check for <tt>triggeredPair</tt> or, in case
     * there's already a pair with the specified remote and local addresses,
     * puts it in the queue instead.
     *
     * @param triggerPair the pair containing the local and remote candidate
     * that we'd need to trigger a check for.
     * @return Whether a triggered check was started
     */
    private boolean triggerCheck(CandidatePair triggerPair)
    {
        //first check whether we already know about the remote address in case
        //we've just discovered a peer-reflexive candidate.
        CandidatePair knownPair
            = findCandidatePair(
                triggerPair.getLocalCandidate().getTransportAddress(),
                triggerPair.getRemoteCandidate().getTransportAddress());

        IceMediaStream parentStream = triggerPair.getLocalCandidate()
            .getParentComponent().getParentStream();

        if (knownPair != null)
        {
            boolean useCand = triggerPair.useCandidateReceived();

            //if the incoming request contained a USE-CANDIDATE attribute then
            //make sure we don't lose this piece of info.
            if (useCand)
                knownPair.setUseCandidateReceived();

            triggerPair = knownPair;

            //we already know about the remote address so we only need to
            //trigger a check for the existing pair

            if (knownPair.getState() == CandidatePairState.SUCCEEDED )
            {
                //7.2.1.5. Updating the Nominated Flag
                if (!isControlling() && useCand)
                {
                    logger.debug(() -> "update nominated flag");
                    // If the Binding request received by the agent had the
                    // USE-CANDIDATE attribute set, and the agent is in the
                    // controlled role, the agent looks at the state of the
                    // pair ....
                    // If the state of this pair is Succeeded, it means that a
                    // previous check generated by this pair produced a
                    // successful response. This would have caused the agent to
                    // construct a valid pair when that success response was
                    // received. The agent now sets the nominated flag in the
                    // valid pair to true.
                    nominationConfirmed( triggerPair );

                    //the above may have caused us to exit, and so we need to
                    //make the call below in order to make sure that we update
                    //ICE processing state.
                    checkListStatesUpdated();
                }

                if (getState() == IceProcessingState.TERMINATED)
                {
                    return shouldRespondAfterTermination(knownPair);
                }
                return true;
            }

            // RFC 5245: If the state of that pair is In-Progress, the agent
            // cancels the in-progress transaction.
            if (knownPair.getState() == CandidatePairState.IN_PROGRESS )
            {
                TransactionID checkTransaction
                    = knownPair.getConnectivityCheckTransaction();

                getStunStack().cancelTransaction(checkTransaction);
            }

            if (connCheckClient.isStopped())
            {
                // Connectivity checks are over, so the triggered check which we would schedule below would never be
                // sent (and the pair would be left in the Waiting state forever).
                recheckPairAfterTermination(knownPair);
                return shouldRespondAfterTermination(knownPair);
            }
        }
        else
        {
            //it appears that we've just discovered a peer-reflexive address.
            // RFC 5245: If the pair is not already on the check list:
            // The pair is inserted into the check list based on its priority
            // Its state is set to Waiting [and it] is enqueued into the
            // triggered check queue.
            //
            // Local addition: if we're already stopped, we're never going to send the
            // check for the triggered pair, so don't enqueue it.
            if (connCheckClient.isStopped())
            {
                logger.warn("Received check for unknown candidate pair " + triggerPair.toRedactedString() +
                        " when client is stopped.");
                return false;
            }
            if (triggerPair.getParentComponent().getSelectedPair() == null)
                logger.info("Add peer CandidatePair with new reflexive " +
                        "address to checkList: " + triggerPair.toRedactedString());
            parentStream.addToCheckList(triggerPair);
        }

        // RFC 5245: The agent MUST create a new connectivity check for that
        // pair (representing a new STUN Binding request transaction) by
        // enqueueing the pair in the triggered check queue.  The state of
        // the pair is then changed to Waiting.
        // Emil: This actually applies for all cases.
        /*
         * Lyubomir: The connectivity checks for a CheckList are started
         * elsewhere as soon as and only if the CheckList changes from frozen
         * to unfrozen. Since CheckList#scheduleTriggeredCheck will change
         * triggerPair to Waiting and will thus unfreeze its CheckList, make
         * sure that the connectivity checks for the CheckList are started.
         * Otherwise, the connectivity checks for the CheckList may never be
         * started (which may make the Agent remain running forever).
         */
        CheckList checkList = parentStream.getCheckList();
        boolean wasFrozen = checkList.isFrozen();

        checkList.scheduleTriggeredCheck(triggerPair);
        if (wasFrozen && !checkList.isFrozen())
            connCheckClient.startChecks(checkList);

        return true;
    }

    /**
     * Decides whether to respond to a connectivity check received on a known pair after ICE processing has
     * terminated. We only respond to checks on pairs whose remote address we are keeping alive (with the
     * {@link KeepAliveStrategy#SELECTED_ONLY} strategy this is just the selected pair). A remote endpoint which checks
     * a pair we do not keep alive (e.g. because its address has changed due to a NAT rebinding, or because the pair
     * is not among the ones we keep alive) fails its consent checks on that pair and stops using it, or restarts ICE,
     * instead of continuing on a pair we will not use.
     */
    private boolean shouldRespondAfterTermination(CandidatePair knownPair)
    {
        boolean respond = knownPair.getParentComponent().hasKeepAlivePairForRemoteAddress(
                knownPair.getRemoteCandidate().getTransportAddress());
        if (!respond)
        {
            logger.warn("Received connectivity check on non-keep-alive pair " +
                    knownPair.toRedactedString() + " when ICE processing is terminated");
        }
        return respond;
    }

    /**
     * Handles a connectivity check received, after ICE processing has terminated, on a known pair which is not in the
     * SUCCEEDED state. If the pair is one we would keep alive had it succeeded (see
     * {@link Component#wantsKeepAlive(CandidatePair)}), the remote side checking it suggests that it wants to use it,
     * e.g. because it has become available again after it failed and was removed from the keep-alive pairs. Add it to
     * the keep-alive pairs and check it: if our check succeeds the pair becomes SUCCEEDED and usable; otherwise it
     * will be removed again once it has been failed for long enough.
     * <p>
     * This is rate-limited by the fact that the pair is only re-checked when it is added to the keep-alive set, and
     * a pair is not re-added for a while after it has been removed.
     */
    private void recheckPairAfterTermination(CandidatePair pair)
    {
        Component component = pair.getParentComponent();
        if (!performConsentFreshness)
        {
            // Without consent freshness checks the pair could never become SUCCEEDED (or FAILED) again.
            return;
        }
        if (component.wantsKeepAlive(pair) && component.addKeepAlivePair(pair))
        {
            logger.info("Re-checking pair " + pair.toRedactedShortString()
                    + " after receiving a connectivity check on it.");
            sendKeepAlive(pair);
        }
    }

    /**
     * Sends a keep-alive to a pair: a consent freshness check (a STUN Binding request) if consent freshness is
     * enabled, and a STUN Binding indication otherwise.
     */
    private void sendKeepAlive(CandidatePair pair)
    {
        if (performConsentFreshness)
        {
            TransactionID transactionID = connCheckClient.startCheckForPair(
                pair,
                (int) config.getConsentFreshnessOriginalWaitInterval().toMillis(),
                (int) config.getConsentFreshnessMaxWaitInterval().toMillis(),
                config.getMaxConsentFreshnessRetransmissions());
            if (transactionID == null)
            {
                // The check could not be sent (e.g. the socket is gone). Treat it like a check which timed out, so
                // that the pair is eventually removed from the keep-alive pairs.
                logger.debug(() -> "Failed to send keep-alive for pair " + pair.toRedactedShortString());
                pair.setStateFailed();
            }
        }
        else
        {
            connCheckClient.sendBindingIndicationForPair(pair);
        }
    }

    /**
     * Adds <tt>pair</tt> to that list of valid candidates for its parent
     * stream.
     *
     * @param validPair the {@link CandidatePair} we'd like to validate.
     */
    protected void validatePair(CandidatePair validPair)
    {
        Component parentComponent = validPair.getParentComponent();
        IceMediaStream parentStream = parentComponent.getParentStream();

        parentStream.addToValidList(validPair);
    }

    /**
     * Raises <tt>pair</tt>'s nomination flag and schedules a triggered check.
     * Does nothing if a pair has already been nominated for the
     * {@link Component} of <tt>pair</tt> (see
     * {@link Component#getNominatedPair()}): the controlling agent nominates
     * only one pair per component (RFC 8445, section 8.1.1). The nominated
     * pair is never reset, so this agent does not nominate another pair when
     * the connectivity check for the nominated pair fails either. (RFC 8445,
     * section 7.2.5.3.4, has the check list fail in that case, which this
     * agent does not do.)
     * <p>
     * Applications only need to use this method if they disable this
     * <tt>Agent</tt>'s internal nomination and implement their own nominator
     * and turn off nominations in this agent.
     *
     * @param pair the {@link CandidatePair} that we'd like to nominate and that
     * we'd like to schedule a triggered check for.
     *
     * @throws IllegalStateException if this <tt>Agent</tt> is not a controlling
     * agent and can therefore not nominate pairs.
     *
     * @see Agent#setNominationStrategy(NominationStrategy)
     */
    public synchronized void nominate(CandidatePair pair)
        throws IllegalStateException
    {
        if (!isControlling())
        {
            throw new IllegalStateException(
                    "Only controlling agents can nominate pairs");
        }

        Component parentComponent = pair.getParentComponent();
        IceMediaStream parentStream = parentComponent.getParentStream();

        //pair.nominate() records the pair in its component, and this method
        //is synchronized, so two concurrent calls cannot both get past this
        //check.
        if (parentComponent.getNominatedPair() == null)
        {
            logger.debug("verify if nominated pair answer again");
            pair.nominate();
            parentStream.getCheckList().scheduleTriggeredCheck(pair);
        }
        else
        {
            logger.debug(() ->
                    "Not nominating " + pair.toRedactedShortString()
                        + ": a pair has already been nominated for "
                        + parentComponent.toShortString() + ".");
        }
    }

    /**
     * Returns the {@link NominationStrategy} that we use in order to
     * decide if and when we should nominate valid pairs.
     *
     * @return the strategy that we are using for nominating
     * valid {@link CandidatePair}s.
     */
    public NominationStrategy getNominationStrategy()
    {
        return this.nominator.getStrategy();
    }

    /**
     * Specifies the {@link NominationStrategy} that we should use in order to
     * decide if and when we should nominate valid pairs.
     *
     * @param strategy the strategy that we'd like to use for nominating
     * valid {@link CandidatePair}s.
     */
    public void setNominationStrategy(NominationStrategy strategy)
    {
        this.nominator.setStrategy(strategy);
    }

    /**
     * Indicates that we have received a response to a request that either
     * contained the <tt>USE-CANDIDATE</tt> attribute or was triggered by an
     * incoming request that did.
     *
     * @param nominatedPair the {@link CandidatePair} whose nomination has
     * just been confirmed.
     */
    protected void nominationConfirmed(CandidatePair nominatedPair)
    {
        nominatedPair.nominate();

        Component parentComponent = nominatedPair.getParentComponent();
        IceMediaStream parentStream = parentComponent.getParentStream();
        CheckList checkList = parentStream.getCheckList();

        if ( checkList.getState() == CheckListState.RUNNING )
        {
            checkList.handleNominationConfirmed(nominatedPair);
        }

        //Once there is at least one nominated pair in the valid list for
        //every component of the media stream and the state of the
        //check list is Running
        if (parentStream.allComponentsHaveSelected()
           && checkList.getState() == CheckListState.RUNNING)
        {
            //The agent MUST change the state of processing for its check
            //list for that media stream to Completed.
            checkList.setState(CheckListState.COMPLETED);
        }
    }

    /**
     * After updating check list states as a result of an incoming response
     * or a timeout event the method goes through all check lists and tries
     * to assess the state of ICE processing.
     */
    protected void checkListStatesUpdated()
    {
        boolean allListsEnded = true;
        boolean atLeastOneListSucceeded = false;

        if (getState().isEstablished())
        {
            return;
        }

        List<IceMediaStream> streams = getStreams();

        for (IceMediaStream stream : streams)
        {
            CheckListState checkListState = stream.getCheckList().getState();

            if (checkListState == CheckListState.RUNNING)
            {
                allListsEnded = false;
                break;
            }
            else if (checkListState == CheckListState.COMPLETED)
            {
                logger.debug("CheckList of stream " + stream.getName() + " is COMPLETED");
                atLeastOneListSucceeded = true;
            }
        }


        if (!allListsEnded)
        {
            return;
        }

        if (!atLeastOneListSucceeded)
        {
            //all lists ended but none succeeded. No love today ;(
            if (logger.isInfoEnabled())
            {
                if (connCheckClient.isAlive()
                    || connCheckServer.isAlive())
                {
                    logger.info("Suspicious ICE connectivity failure. Checks" +
                        " failed but the remote end was able to reach us.");
                }

                logger.info("ICE state is FAILED");
            }

            terminate(IceProcessingState.FAILED);
            return;
        }

        //Once the state of each check list is Completed:
        //The agent sets the state of ICE processing overall to Completed.
        if (getState() != IceProcessingState.RUNNING)
        {
            //Oh, seems like we already did this.
            return;
        }

        // The race condition in which another thread enters COMPLETED right
        // under our nose here has been observed (and not in a single instance)
        // So check that we did indeed just trigger the change.
        if (!setState(IceProcessingState.COMPLETED))
        {
            return;
        }

        // keep ICE running (answer STUN Binding requests, send STUN Binding
        // indications or requests)
        scheduleStunKeepAlive();

        scheduleTermination();

        //print logs for the types of addresses we chose.
        logCandTypes();
    }

    /**
     * Goes through all streams and components and prints into the logs the type
     * of local candidates that were selected as well as the server that
     * were used (if any) to obtain them.
     */
    private void logCandTypes()
    {
        List<IceMediaStream> strms = getStreams();

        for (IceMediaStream stream : strms)
        {
            for (Component component : stream.getComponents())
            {
                CandidatePair selectedPair = component.getSelectedPair();

                StringBuffer buf
                    = new StringBuffer( "Harvester used for selected pair for ");
                buf.append(component.toShortString());
                buf.append(": ");

                if (selectedPair == null)
                {
                    buf.append("none (conn checks failed)");
                    logger.debug(buf.toString());
                    continue;
                }

                Candidate<?> localCnd = selectedPair.getLocalCandidate();

                TransportAddress serverAddr = localCnd.getStunServerAddress();

                buf.append(localCnd.getType());

                if (serverAddr != null)
                {
                    buf.append(" (STUN server = ");
                    buf.append(serverAddr);
                    buf.append(")");
                }
                else
                {
                    TransportAddress relayAddr
                        = localCnd.getRelayServerAddress();

                    if (relayAddr != null)
                    {
                        buf.append(" (relay = ");
                        buf.append(relayAddr);
                        buf.append(")");
                    }
                }
                logger.debug(buf.toString());
            }
        }
    }

    /**
     * Returns the number of host {@link Candidate}s in this {@link Agent}.
     *
     * @return the number of host {@link Candidate}s in this {@link Agent}.
     */
    protected int countHostCandidates()
    {
        int num = 0;

        synchronized (mediaStreams)
        {
            Collection<IceMediaStream> streamsCol = mediaStreams.values();

            for (IceMediaStream stream : streamsCol)
            {
                num += stream.countHostCandidates();
            }
        }

        return num;
    }

    /**
     * Lets the application specify a custom value for the <tt>Ta</tt> timer
     * so that we don't calculate one.
     *
     * @param taValue the value of the <tt>Ta</tt> timer that the application
     * would like us to use rather than calculate one.
     */
    public void setTa(long taValue)
    {
        this.taValue = taValue;
    }

    /**
     * Calculates the value of the <tt>Ta</tt> pace timer according to the
     * number and type of {@link IceMediaStream}s this agent will be using.
     * <p>
     * During the gathering phase of ICE (Section 4.1.1) and while ICE is
     * performing connectivity checks (Section 7), an agent sends STUN and
     * TURN transactions.  These transactions are paced at a rate of one
     * every <tt>Ta</tt> milliseconds.
     * <p>
     * As per RFC 5245, the value of <tt>Ta</tt> should be configurable so if
     * someone has set a value of their own, we return that value rather than
     * calculating a new one.
     *
     * @return the value of the <tt>Ta</tt> pace timer according to the
     * number and type of {@link IceMediaStream}s this agent will be using or
     * a pre-configured value if the application has set one.
     */
    protected long calculateTa()
    {
        //if application specified a value - use it. other wise return ....
        // eeeer ... a "dynamically" calculated one ;)
        if (taValue != -1)
            return taValue;

        /* RFC 5245 says that Ta is:
         *
         *     Ta_i = (stun_packet_size / rtp_packet_size) * rtp_ptime
         *
         *                               1
         *         Ta = MAX (20ms, ------------------- )
         *                               k
         *                             ----
         *                             \        1
         *                              >    ------
         *                             /       Ta_i
         *                             ----
         *                              i=1
         *
         * In this implementation we assume equal values of
         * stun_packet_size and rtp_packet_size. rtp_ptime is also assumed to be
         * 20ms. One day we should probably let the application modify them.
         * Until then however the above formula would always be equal to.
         *                            1
         *         Ta = MAX (20ms, ------- )
         *                            k
         *                           ---
         *                            20
         * which gives us Ta = MAX (20ms, 20/k) which is always 20.
         */
        return 20;
    }

    /**
     * Calculates the value of the retransmission timer to use in STUN
     * transactions, while harvesting addresses (not to confuse with the RTO
     * for the STUN transactions used in connectivity checks).
     *
     * @return the value of the retransmission timer to use in STUN
     * transactions, while harvesting addresses.
     */
    protected long calculateStunHarvestRTO()
    {
        /* RFC 5245 says:
         * RTO = MAX (100ms, Ta * (number of pairs))
         * where the number of pairs refers to the number of pairs of candidates
         * with STUN or TURN servers.
         *
         * Go figure what "pairs of candidates with STUN or TURN servers" means.
         * Let's assume they meant the number stun transactions we'll start
         * while harvesting.
         */

        return Math.max(100, calculateTa() * 2 * countHostCandidates());
    }

    /**
     * Calculates the value of the retransmission timer to use in STUN
     * transactions, used in connectivity checks (not to confused with the RTO
     * for the STUN address harvesting).
     *
     * @return the value of the retransmission timer to use in STUN connectivity
     * check transactions..
     */
    protected long calculateStunConnCheckRTO()
    {
        /* RFC 5245 says:
         * For connectivity checks, RTO SHOULD be configurable and SHOULD have
         * a default of:
         *
         * RTO = MAX (100ms, Ta*N * (Num-Waiting + Num-In-Progress))
         *
         * where Num-Waiting is the number of checks in the check list in the
         * Waiting state, Num-In-Progress is the number of checks in the
         * In-Progress state, and N is the number of checks to be performed.
         *
         * Emil: I am not sure I like the formula so we'll simply be returning
         * 100 for the time being.
         */
        return 100;
    }

    /**
     * Initializes and starts the {@link #terminationFuture}
     */
    private void scheduleTermination()
    {
        /*
         * RFC 5245 says: Once ICE processing has reached the Completed state for
         * all peers for media streams using those candidates, the agent SHOULD
         * wait an additional three seconds, and then it MAY cease responding to
         * checks or generating triggered checks on that candidate.  It MAY free
         * the candidate at that time.
         * <p>
         * This method is scheduling such a termination.
         */
        boolean runTerminationImmediately = false;

        synchronized (terminationFutureSyncRoot)
        {
            if (terminationFuture == null)
            {
                long terminationDelay = config.getTerminationDelay().toMillis();

                if (terminationDelay > 0)
                {
                    terminationFuture
                        = agentTasksScheduler.schedule(
                            terminationRunnable,
                            terminationDelay,
                            TimeUnit.MILLISECONDS);
                }
                else
                {
                    runTerminationImmediately = true;
                }
            }
        }

        if (runTerminationImmediately)
        {
            terminationRunnable.run();
        }
    }

    /**
     * Schedules repeated background task which sends STUN keep-alives
     * once this <tt>Agent</tt> is <tt>COMPLETED</tt>.
     */
    private void scheduleStunKeepAlive()
    {
        boolean noKeepAlives
            = StackProperties.getBoolean(
                StackProperties.NO_KEEP_ALIVES,
                false);
        if (noKeepAlives || !stunKeepAliveRunner.shouldRunStunKeepAlive())
        {
            return;
        }

        stunKeepAliveRunner.schedule();
    }


    /**
     * Terminates this <tt>Agent</tt> by stopping the handling of connectivity
     * checks and setting a specific termination state on it.
     *
     * @param terminationState the state that we'd like processing to terminate
     * with i.e. either {@link IceProcessingState#TERMINATED} or
     * {@link IceProcessingState#FAILED}
     */
    private void terminate(IceProcessingState terminationState)
    {
        if (!IceProcessingState.FAILED.equals(terminationState)
                && !IceProcessingState.TERMINATED.equals(terminationState))
            throw new IllegalArgumentException("terminationState");

        // stop making any checks.
        connCheckClient.stop();

        //do not stop the conn check server here because it may still need to
        //process STUN Binding Requests that remote agents may send our way.
        //we'll do this in "free()" instead.
        //connCheckServer.stop();

        setState(terminationState);
    }

    /**
     * Adds or removes ICE characters (i.e. ALPHA, DIGIT, +, or /) to or from a
     * specific <tt>String</tt> in order to produce a <tt>String</tt> with a
     * length within a specific range.
     *
     * @param s the <tt>String</tt> to add or remove characters to or from in
     * case its length is less than <tt>min</tt> or greater than <tt>max</tt>
     * @param min the minimum length in (ICE) characters of the returned
     * <tt>String</tt>
     * @param max the maximum length in (ICE) characters of the returned
     * <tt>String</tt>
     * @return <tt>s</tt> if its length is greater than or equal to
     * <tt>min</tt> and less than or equal to <tt>max</tt>; a new
     * <tt>String</tt> which is equal to <tt>s</tt> with prepended ICE
     * characters if the length of <tt>s</tt> is less than <tt>min</tt>; a new
     * <tt>String</tt> which is composed of the first <tt>max</tt> characters of
     * <tt>s</tt> if the length of <tt>s</tt> is greater than <tt>max</tt>
     * @throws IllegalArgumentException if <tt>min</tt> is negative or
     * <tt>max</tt> is less than <tt>min</tt>
     * @throws NullPointerException if <tt>s</tt> is equal to <tt>null</tt>
     */
    private String ensureIceAttributeLength(String s, int min, int max)
    {
        if (s == null)
            throw new NullPointerException("s");
        if (min < 0)
            throw new IllegalArgumentException("min " + min);
        if (max < min)
            throw new IllegalArgumentException("max " + max);

        int length = s.length();
        int numberOfIceCharsToAdd = min - length;

        if (numberOfIceCharsToAdd > 0)
        {
            StringBuilder sb = new StringBuilder(min);

            for (; numberOfIceCharsToAdd > 0; --numberOfIceCharsToAdd)
            {
                sb.append('0');
            }
            sb.append(s);
            s = sb.toString();
        }
        else if (max < length)
        {
            s = s.substring(0, max);
        }
        return s;
    }

    /**
     * Called by the garbage collector when garbage collection determines that
     * there are no more references to this instance. Calls {@link #free()} on
     * this instance.
     *
     * @throws Throwable if anything goes wrong and the finalization of this
     * instance is to be halted
     * @see #free()
     */
    @Override
    protected void finalize()
        throws Throwable
    {
        free();

        super.finalize();
    }

    /**
     * Prepares this <tt>Agent</tt> for garbage collection by ending all related
     * processes and freeing its <tt>IceMediaStream</tt>s, <tt>Component</tt>s
     * and <tt>Candidate</tt>s. This method will also place the agent in the
     * terminated state in case it wasn't already there.
     */
    public void free()
    {
        logger.debug(() -> "Free ICE agent");

        shutdown = true;

        //stop sending keep alives (STUN Binding Indications).
        stunKeepAliveRunner.cancel();

        // cancel termination timer in case agent is freed
        // before termination timer is triggered
        synchronized (terminationFutureSyncRoot)
        {
            if (terminationFuture != null)
            {
                terminationFuture.cancel(true);
                terminationFuture = null;
            }
        }

        //stop responding to STUN Binding Requests.
        connCheckServer.stop();

        /*
         * Set the IceProcessingState#TERMINATED state on this Agent unless it
         * is in a termination state already.
         */
        IceProcessingState state = getState();

        if (!IceProcessingState.FAILED.equals(state)
             && !IceProcessingState.TERMINATED.equals(state))
        {
            terminate(IceProcessingState.TERMINATED);
        }

        /* Stop all outstanding transactions */
        getStunStack().shutDown();

        // Free its IceMediaStreams, Components and Candidates.
        boolean interrupted = false;

        logger.debug(() -> "remove streams");
        for (IceMediaStream stream : getStreams())
        {
            try
            {
                removeStream(stream);
                logger.debug("remove stream " + stream.getName());
            }
            catch (Throwable t)
            {
                logger.debug(() ->
                        "remove stream " + stream.getName() + " failed: " + t);
                if (t instanceof InterruptedException)
                    interrupted = true;
                else if (t instanceof ThreadDeath)
                    throw (ThreadDeath) t;
            }
        }
        if (interrupted)
            Thread.currentThread().interrupt();

        logger.debug(() -> "ICE agent freed");
    }

    /**
     * Returns the current generation of this ICE Agent. A generation is an
     * index, starting at 0, that enables the parties to keep track of updates
     * to the candidate throughout the life of the session.
     *
     * @return the current generation of this ICE Agent
     */
    public int getGeneration()
    {
        return generation;
    }

    /**
     * Specifies the current generation of this ICE Agent. A generation is an
     * index, starting at 0, that enables the parties to keep track of updates
     * to the candidate throughout the life of the session.
     *
     * @param generation the current generation of this ICE Agent
     */
    public void setGeneration(int generation)
    {
        this.generation = generation;
    }

    /**
     * Returns the selected pair for the RTP component for the ICE media stream
     * with name <tt>streamName</tt> of this Agent, or <tt>null</tt>.
     *
     * @param streamName The stream name.
     *
     * @return the selected pair for the RTP component for the ICE media stream
     * with name <tt>streamName</tt> of this Agent, or <tt>null</tt>.
     */
    private CandidatePair getSelectedPair(String streamName)
    {
        IceMediaStream stream = getStream(streamName);
        if (stream != null)
        {
            Component component = stream.getComponent(Component.RTP);
            if (component != null)
                return component.getSelectedPair();
        }
        return null;
    }

    /**
     * Returns the selected local candidate for this Agent.
     *
     * @param streamName The stream name (AUDIO, VIDEO);
     *
     * @return The selected local candidate for this Agent. Null if no pair is
     * selected.
     */
    public LocalCandidate getSelectedLocalCandidate(String streamName)
    {
        CandidatePair candidatePair = getSelectedPair(streamName);

        return
            (candidatePair == null) ? null : candidatePair.getLocalCandidate();
    }

    /**
     * Returns the selected remote candidate for this Agent.
     *
     * @param streamName The stream name (AUDIO, VIDEO);
     *
     * @return The selected remote candidate for this Agent. Null if no pair is
     * selected.
     */
    public RemoteCandidate getSelectedRemoteCandidate(String streamName)
    {
        CandidatePair candidatePair = getSelectedPair(streamName);

        return
            (candidatePair == null) ? null : candidatePair.getRemoteCandidate();
    }

    /**
     * Indicates whether this agent is currently set to trickle candidates
     * rather than gathering them synchronously while components are being
     * added. When trickling is turned on, the agent will only gather host
     * addresses for newly added components. When trickling is off, all
     * harvesting for a specific component will be executed when that component
     * is being added.
     *
     * @return <tt>false</tt> if this agent is configured to perform all
     * harvesting when components are being added and <tt>false</tt> otherwise.
     */
    public boolean isTrickling()
    {
        return trickle;
    }

    /**
     * Determines whether this agent will trickle candidates rather than
     * gather them synchronously while components are being added. When
     * trickling is turned on, the agent will only gather host addresses for
     * newly added components. When trickling is off, all harvesting for a
     * specific component will be executed when that component is being added.
     *
     * @param trickle <tt>false</tt> if this agent is configured to perform all
     * harvesting when components are being added and <tt>false</tt> otherwise.
     */
    public void setTrickling(boolean trickle)
    {
        this.trickle = trickle;
    }


    /**
     * Returns the harvesting time (in ms) for the harvester given in parameter.
     *
     * @param harvesterName The class name if the harvester.
     *
     * @return The harvesting time (in ms) for the harvester given in parameter.
     */
    public long getHarvestingTime(String harvesterName)
    {
        long harvestingTime = 0;

        for (CandidateHarvester harvester : harvesters)
        {
            if (harvester.getClass().getName().endsWith(harvesterName))
            {
                harvestingTime
                    = harvester.getHarvestStatistics().getHarvestDuration();
                // There may be several harvester with the same class name.
                // Thus, returns only an active one (if any).
                if (harvestingTime != 0)
                {
                    return harvestingTime;
                }
            }
        }

        return 0;
    }

    /**
     * Returns the number of harvests that a harvester with a specific class
     * name has completed so far.
     *
     * @param harvesterName the class name of the harvester for which the
     * number of completed harvests is to be returned
     * @return the number of harvests that the harvester with the specified
     * <tt>harvesterName</tt> has completed so far if such a harvester exists
     * and has completed at least one harvest; otherwise, zero
     */
    public int getHarvestCount(String harvesterName)
    {
        int harvestCount;

        for (CandidateHarvester harvester : harvesters)
        {
            if (harvester.getClass().getName().endsWith(harvesterName))
            {
                harvestCount
                    = harvester.getHarvestStatistics().getHarvestCount();
                // There may be several harvester with the same class name.
                // Thus, returns only an active one (if any).
                if (harvestCount != 0)
                {
                    return harvestCount;
                }
            }
        }

        return 0;
    }

    /**
     * Returns the combined harvesting time for all harvesters in this agent.
     *
     * @return the total time this agent has spent harvesting.
     */
    public long getTotalHarvestingTime()
    {
        long harvestDuration = 0;

        for (CandidateHarvester harvester : harvesters)
        {
            harvestDuration
                += harvester.getHarvestStatistics().getHarvestDuration();
        }

        return harvestDuration;
    }

    /**
     * Returns the total number of harvests completed by this agent. Normally,
     * this number should be equal to <tt>NB_HARVESTERS * NB_COMPONENTS</tt> but
     * could be less, for example, if some harvesters were disabled for
     * inefficiency.
     *
     * @return the number of harvests this agent has completed.
     */
    public int getHarvestCount()
    {
        int harvestCount = 0;

        for (CandidateHarvester harvester : harvesters)
        {
            harvestCount += harvester.getHarvestStatistics().getHarvestCount();
        }

        return harvestCount;
    }

    /**
     * Gets the indicator which determines whether this <tt>Agent</tt> is to
     * perform consent freshness.
     *
     * @return <tt>true</tt> if this <tt>Agent</tt> is to perform consent
     * freshness; otherwise, <tt>false</tt>
     */
    public boolean getPerformConsentFreshness()
    {
        return performConsentFreshness;
    }

    /**
     * Sets the indicator which determines whether this <tt>Agent</tt> is to
     * perform consent freshness.
     *
     * @param performConsentFreshness <tt>true</tt> if this <tt>Agent</tt> is to
     * perform consent freshness; otherwise, <tt>false</tt>
     */
    public void setPerformConsentFreshness(boolean performConsentFreshness)
    {
        this.performConsentFreshness = performConsentFreshness;
    }

    /**
     * Sets the logging level for this {@link Agent} and its components.
     * @param level the level to set.
     */
    public void setLoggingLevel(Level level)
    {
        logger.setLevel(level);
    }

    /**
     * Gets the logging level for this {@link Agent} and its components.
     */
    public Level getLoggingLevel()
    {
        return logger.getLevel();
    }

    /**
     * @return this {@link Agent}'s {@link Logger}.
     */
    protected Logger getLogger()
    {
        return logger;
    }

    /**
     * A class to schedule and perform Stun keep-alive checks
     */
    private final class StunKeepAliveRunner extends PeriodicRunnable
    {
        private final long consentFreshnessInterval = config.getConsentFreshnessInterval().toMillis();

        /**
         * Whether this runner has sent keep-alives.
         */
        private volatile boolean keepAliveSent = false;

        StunKeepAliveRunner()
        {
            super(agentTasksScheduler, agentTasksExecutor);
        }

        /**
         * Returns the delay until the next keep-alives, or a negative value if this runner must not run.
         * <p>
         * The delay is one interval (randomized, if the configuration says so). For the first keep-alives, the
         * interval starts when the agent last sent a connectivity check on a selected pair, and not when the agent
         * entered the COMPLETED state. A keep-alive at the time when the agent selects a pair would come directly
         * after the checks on that pair, and the pair would then have two checks with almost no time between them.
         */
        @Override
        protected Duration getDelayUntilNextRun()
        {
            if (!shouldRunStunKeepAlive())
            {
                return Duration.ofMillis(-1);
            }

            double r = 1;
            if (config.getRandomizeConsentFreshnessInterval())
            {
                r = 0.8d + ThreadLocalRandom.current().nextDouble() * 0.4;
            }
            Duration delay = Duration.ofMillis((long) (consentFreshnessInterval * r));

            if (!keepAliveSent)
            {
                delay = delay.minus(getTimeSinceLastCheckOnSelectedPairs());
                if (delay.isNegative())
                {
                    // A negative delay stops the runner.
                    delay = Duration.ZERO;
                }
            }
            return delay;
        }

        /**
         * Returns the time since the agent last sent a connectivity check on a selected pair. If the agent has more
         * than one selected pair, this is the longest of these times, so that no selected pair waits for more than
         * one interval. It is zero if the agent has sent no check on a selected pair.
         */
        private Duration getTimeSinceLastCheckOnSelectedPairs()
        {
            Duration longest = Duration.ZERO;

            for (IceMediaStream stream : getStreams())
            {
                for (Component component : stream.getComponents())
                {
                    CandidatePair selectedPair = component.getSelectedPair();
                    Duration time = selectedPair == null ? null : selectedPair.getTimeSinceLastCheckSent();

                    if (time != null && time.compareTo(longest) > 0)
                    {
                        longest = time;
                    }
                }
            }
            return longest;
        }

        @Override
        protected void run()
        {
            if (!shouldRunStunKeepAlive())
            {
                // The agent was freed after this run was scheduled.
                return;
            }
            try
            {
                sendKeepAlive();
            }
            catch (Exception e)
            {
                logger.warn("Error while sending keep alive", e);
            }
        }

        private void sendKeepAlive()
        {
            keepAliveSent = true;

            for (IceMediaStream stream : getStreams())
            {
                for (Component component : stream.getComponents())
                {
                    for (CandidatePair pair : component.getKeepAlivePairs())
                    {
                        if (pair != null)
                        {
                            Agent.this.sendKeepAlive(pair);
                        }
                    }
                }
            }
        }

        /**
         * Determines whether {@link #stunKeepAliveRunner} should run.
         *
         * @return <tt>true</tt> if <tt>{@link #stunKeepAliveRunner}</tt>
         * should run otherwise, <tt>false</tt>
         */
        boolean shouldRunStunKeepAlive()
        {
            IceProcessingState state = Agent.this.state;

            return
                (IceProcessingState.COMPLETED.equals(state)
                    || IceProcessingState.TERMINATED.equals(state))
                    && !shutdown;
        }
    }
}
