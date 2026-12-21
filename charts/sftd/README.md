# SFTD Chart

In theory the `sftd` chart can be installed on its own, but it's usually
installed as part of the `wire-server` umbrella chart.

## Parameters

```
usage: sftd [-a] [-I <addr>] [-p <port>] [-A <addr>] [-M <addr>] [-r <port>] [-u <URL>] [-b <blacklist> [-l <prefix>] [-O <iflist>] [-P <min>-<max>] [-q] [-w <count>] -T -t <URL> -s <path> -w <count>
	-a              Force authorization
	-I <addr>       Address for HTTP requests (default: 127.0.0.1)
	-p <port>       Port for HTTP requests (default: 8585)
	-A <addr>       Address for media (default: same as request address)
	-M <addr>       Address for metrics requests (default: 127.0.0.1)
	-r <port>       Port for metrics requests (default: 49090)
	-u <URL>        URL to use in responses
	-O <iflist>     Comma seperated list of interface names for media
			 Example: eth0,eth1
	-P <min>-<max>  Port range for media, inclusive
			 (default: the kernel's ephemeral ports)
			 Example: 32768-49151
	-b <blacklist>  Comma seperated client version blacklist
			 Example: <6.2.9,6.2.11
	-l <prefix>     Log to file with prefix
	-q              Quiet (less-verbose logging)
	-T              Use TURN servers when gathering
	-t <url>        Multi SFT TURN URL
	-s <path>       Path to shared secrets file
	-w <count>      Worker count (default: 16)
```

### Required
| Parameter       | Description                                                                                 |
|-----------------|---------------------------------------------------------------------------------------------|
| `host`          | The domain name on which the SFT will be reachable. Should point to your ingress controller |
| `allowOrigin`   | Allows CORS requests on this domain. Set this to the domain of your wire webapp.            |


### Bring your own certificate
| Parameter       | Description                                                                                 |
|-----------------|---------------------------------------------------------------------------------------------|
| `tls.key`       | Private key of the TLS certificate for `host`                                               |
| `tls.crt`       | TLS certificate for `host`                                                                  |

### Cert-manager certificate

| Parameter       | Description                                                                                                                                        |
|-----------------|----------------------------------------------------------------------------------------------------------------------------------------------------|
| `tls.issuerRef` | describes what [Issuer](https://cert-manager.io/docs/reference/api-docs/#meta.cert-manager.io/v1.ObjectReference)  to use to request a certificate |


### Other (optional) parameters

| Parameter                       | Default         | Description                                                                                                                                                                           |
|---------------------------------|-----------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `terminationGracePeriodSeconds` | `0`             | The time to wait after terminating an sft node before shutting it down. Useful to wait for a pod to have less calls before shutting down. Pod won't take new calls whilst terminating |
| `replicaCount`                  | `1`             | Amount of SFT servers to run. Only one SFT server can run per node. So  `replicaCount <= nodeCount`                                                                                   |
| `nodeSelector`, `affinity`      | `{}`            | Used to constraint SFT servers to only run on specific nodes                                                                                                                          |
| `coredeumps.enabled`            | `false`         | Enable recording of coredumps for testing and debugging.                                                                                                                              |
|                                 |                 | WARNING: changing this parameter requires reinstallation of the helm chart. Upgrading is not possible, because `StatefulSet`s have restrictions on what can be patched.               |
|                                 |                 | Required: configure `core_pattern` in the kernel of worker to be `/var/coredumps/core.%t.%h.%e.%p` or similar (same directory)                                                        |
| `coredeumps.storageClassName`   |                 | Storage class to use for creating the Persistent Volumes that holds the coredumps                                                                                                     |
| `clusterDomain`                 | `cluster.local` | The cluster's DNS domain apex, used to build in-cluster service FQDNs.                                                                                                                |
| `mediaPorts.min`, `mediaPorts.max` | unset     | Inclusive UDP port range for sftd's media sockets (`-P <min>-<max>`). Set both or neither; unset, sftd takes ephemeral ports from the kernel. See [Port conflicts and `hostNetwork`](#port-conflicts-and-hostnetwork). |
| `additionalCmdArgs`             | `""`            | Additional command line arguments. Mostly useful for development (until options got their dedicated parameters.)                                                                      |

Please see [values.yaml](./values.yaml) for an overview of other parameters that can be configured.

## Deploy

### Envoy Gateway and ListenerSet

The nginx Ingress remains enabled by default. To use Envoy Gateway instead:

```yaml
ingress:
  enabled: false
gateway:
  enabled: true
host: calling.example.com
allowOrigin: https://webapp.example.com
tls:
  issuerRef:
    name: letsencrypt
    kind: ClusterIssuer
```

Gateway mode uses a `gateway.networking.k8s.io/v1` ListenerSet for HTTPS and
HTTPRoute attachment (tested with Envoy Gateway 1.9.2). Install CRDs and a
controller supporting v1 ListenerSet and its policy targets. Certificates stay
in the release namespace. The required Gateway placeholder listener denies all
routes; its port (`gateway.listeners.placeholder.port`, default 65535) must
differ from HTTPS. Its hostname, `<hash>.placeholder.invalid`, is unique per
Gateway, so Gateways merged by `mergeGateways` can share the port.

The GatewayClass defaults to `envoy`; override `gateway.className` if needed.
For a GatewayClass with `mergeGateways`, set `gateway.envoyProxy.create: false`;
Envoy Gateway rejects merged Gateways that reference an EnvoyProxy.
For an existing Gateway, set `gateway.create: false` and `gateway.name`, plus
`gateway.namespace` if it lives in another namespace; its `allowedListeners`
must admit this release's namespace. The chart manages its own ListenerSet and
policies, not the existing proxy fleet. Both ingress toggles can be enabled
during migration; point DNS at the intended controller.

To share the wire-ingress Gateway (one proxy, IP and TLS profile for all hosts):

```yaml
gateway:
  enabled: true
  create: false
  name: wire-ingress-wire-ingress-gateway  # <wire-ingress release>-wire-ingress-gateway
  # namespace: wire                        # if not in the wire-ingress namespace
  envoyProxy:
    create: false
```

From another namespace, wire-ingress must list it in
`gateway.allowedListenerNamespaces`. Leave `FIPS_202205_tls_profile` off here:
wire-ingress' FIPS patch covers this listener, and a second patch from this
chart would target a listener name that only matches by accident.

TLS defaults to 1.3, using wire-ingress's `gateway.tls`, `gateway.alpn`, and
`gateway.proxyProtocol` settings. For Envoy's FIPS_202205 TLS profile:

```yaml
FIPS_202205_tls_profile: true
gateway:
  patchPolicies:
    xdsNameSchemeV2: true
```

Match `xdsNameSchemeV2` to the controller runtime flag (default false before
Envoy Gateway 1.10, true from 1.10), and enable the controller's
`extensionApis.enableEnvoyPatchPolicy`. On Envoy Gateway 1.9, prefer enabling
the flag (`config.envoyGateway.runtimeFlags.enabled: [XDSNameSchemeV2]`) and
setting `true`: legacy listener names follow ListenerSet creation order, so
another ListenerSet on the Gateway can void the patch. FIPS mode overrides TLS settings with
TLS 1.2/1.3, AES-GCM, and P-256/P-384 key agreement. Use an ECDSA P-256/P-384
certificate; cert-manager defaults to P-384 in this chart. This is a TLS profile,
not a FIPS-certified Envoy binary.

FIPS requires a dedicated, non-merged Gateway in the release namespace; its
patch affects every TLS filter chain on the HTTPS socket, including listeners
without a ClientTrafficPolicy of their own. With an existing
Gateway, check that ClientTrafficPolicy is accepted and EnvoyPatchPolicy is
programmed. For legacy xDS names, set `gateway.patchPolicies.xdsListenerName`
if another listener is first on that port. An unapplied patch leaves a restricted
TLS 1.2 baseline, so also verify a successful TLS 1.3 handshake.

Envoy defaults to two replicas, a PDB with `minAvailable: 1`, and advisory
node/AZ spread. Adjust `gateway.envoyProxy.replicas` and `.topologySpreadKeys`,
or override defaults through `.spec`. A final replica count of one omits the
PDB. SFT replicas and their PDB remain independent. Spread needs eligible nodes
in multiple zones; optional `gateway.zoneAwareRouting.enabled` prefers local
backends and requires the topology injector and node zone labels.

Use `gateway.annotations` for the Gateway and
`gateway.infrastructure.annotations`/`labels` for generated resources (including
load-balancer annotations). `gateway.serviceType` defaults to `LoadBalancer`;
set `gateway.manageServiceType: false` to control it through the EnvoyProxy spec.

Envoy Gateway's [default JSON access logs](https://gateway.envoyproxy.io/docs/tasks/observability/proxy-accesslog/#default-access-log)
are used unchanged. Override them through `gateway.envoyProxy.spec.telemetry.accessLog`.

For a smaller test environment, keep the TLS defaults and reduce infrastructure:

```yaml
gateway:
  envoyProxy:
    replicas: 1
  serviceType: ClusterIP
```

#### Standalone

You can also install `sftd` as stand-alone. This is useful if you want to be
more careful with releases and want to decouple the release lifecycle of `sftd`
and `wire-server`.  For example, if you set `terminationGracePeriodSeconds` to
allow calls to drain to a large number (say a few hours), this would make the
deployment of the `wire-server` umbrella-chart that usually is snappy to run
very slow.


```
helm install sftd wire/sftd \
  --set host=sftd.wire.example \
  --set allowOrigin=https://webapp.wire.example \
  --set-file tls.crt=/path/to/tls.crt \
  --set-file tls.key=/path/to/tls.key
```


the `host` option will be used to set up an `Ingress` object.

The domain in `host` must point to the public IP you have deployed to handle
incoming traffic to your cluster. This is environment-specific.

You can switch between `cert-manager` and own-provided certificates at any
time. Helm will delete the `sftd` secret automatically and then cert-manager
will create it instead.


`allowOrigin` MUST be in sync the domain where the web app is hosted
as configured in the `wire-server` chart or the webapp will not be able to contact the SFT
server.

You MUST configure `brig` to hand out the SFT server to clients, in order for clients to be
able to use the new conference calling features:

```yaml
brig:
  # ...
  optSettings:
    # ...
    setSftStaticUrl: https://sftd.wire.example:443
```

## Routability

We currently require network connectivity between clients and the SFT server
and between the SFT server and the restund servers. In other words; the SFT
server needs to be directly reachable on its public IP to clients and should be
able to reach the restund servers on their public IPs.

More exotic setups _are_ possible but are currently *not* officially supported. Please
contact us if you have different constraints.

### No public IP on default interface

Often on-prem or at certain cloud providers your nodes will not have directly routable public IP addresses
but are deployed in 1:1 NAT.   This chart is able to auto-detect this scenario if your cloud providers adds
an `ExternalIP` field to your kubernetes node objects.

On on-prem you should set an `wire.com/external-ip` annotation on your kubernetes nodes so that sftd is aware
of its external IP when it gets scheduled on a node.

If you use our kubespray playbooks to bootstrap kubernetes, you simply have to
set the `external_ip` field in your `group_vars`
```yaml
# inventory/group_vars/k8s-cluster
node_annotations:
  wire.com/external-ip: {{ external_ip }}
```
And the `external_ip` is set in the inventory per node:
```
node0 ansible_host=.... ip=...  external_ip=aaa.xxx.yyy.zzz
```

If you are hosting Kubernetes through other means you can annotate your nodes manually:
```
$ kubectl annotate node $HOSTNAME wire.com/external-ip=$EXTERNAL_IP
```

## Rollout

Kubernetes will shut down pods and start new ones when rolling out a release. Any calls
that were in progress on said pod will be terminated and will cause the call to drop.

Kubernetes can be configured to wait for a certain amount of seconds before
stopping the pod. During this timeframe new calls wil not be initiated on the
pod, but existing calls will also not be disrupted. If you want to roll out a
release with minimal impact you can set the
[`terminationGracePeriodSeconds`](./values.yaml#L18) option to the maximum
length you want to wait before cutting off calls.

For example to cordon SFTs for one hour before dropping calls:
```
helm upgrade sftd wire/sftd --set terminationGracePeriodSeconds=3600
```

Currently due to the fact we're using a `StatefulSet` to orchestrate update
rollouts, and `StatefulSet`s will not replace all pods at once but instead
one-for-one (aka. *rolling update*), a rollout of a release will take `oldReplicas * terminationGracePeriodSeconds`
to complete.


## Scaling up or down

You can scale up and down by specifying `replicas`:

```yaml
sftd:
  replicaCount: 3
```

By default we provision *1* replica.

Note that due to the usage of `hostNetwork` there can only be _one_ instance of
`sftd` per Kubernetes node.  You will need as many nodes available as you have
replicas.

As a rule of thumb we support *50* concurrent connections per *1 vCPU*. These
numbers might improve as we work on optimizing the SFTD code. You should adjust
the amount of replicas based on your expected usage patterns and Kubernetes
node specifications.

If you're using a Kubernetes cloud offering, we recommend setting up cluster
auto-scaling so that you automatically provision new Kubernetes nodes when the
amount of replicas increases above the amount of nodes available.


## Multiple sftd deployments in a single cluster
Because sftd uses the `hostNetwork` and binds to the public IP of the node,
there can only be one `sftd` pod running per node in the cluster.  Within a
single `StatefulSet` kubernetes will make sure no two pods are scheduled on the
same machine automatically. However, if you have multiple `sftd` deployments under
different releases names or in a different namespace more care has to be taken.

You can set the `nodeSelector` option; to make sure your sftd releases run on disjoint sets of nodes.

For example, consider the following inventory of nodes, where there are two groups
annotated with

```
[sftd-prod:vars]
node_labels="wire.com/role=sftd-prod"
[sftd-staging:vars]
node_labels="wire.com/role=sftd-staging"

[sftd-prod]
node0
node1
node3

[sftd-staging]
node4
```

Then we can make two `sftd` deployments and make sure Kubernetes schedules them on distinct set of nodes:

```
helm install wire-prod charts/wire-server --set 'nodeSelector.wire\.com/role=sftd-prod' ...other-flags
helm install wire-staging charts/wire-server --set 'nodeSelector.wire\.com/role=sftd-staging' ...other-flags
```


## Port conflicts and `hostNetwork`

Kubernetes by default allocates node ports in the `30000-32768` range. This can
be adjusted with the `--service-nodeport-range` flag.
https://kubernetes.io/docs/concepts/services-networking/service/ SFTD asks the
kernel for free ports, which by default are in the `32768-61000` range
(https://ma.ttias.be/linux-increase-ip_local_port_range-tcp-port-range/).

On a default installation these ranges do not overlap and sftd should never have
conflicts with kubernetes components. You should however check that on your OS
these ranges aren't configured differently.

sftd binds one UDP media socket per call participant and media interface (all host interfaces, or those given with `-O`). These are the ports clients send media to, on the address sftd advertises (`mediaIP`). With `mediaPorts.min` and `mediaPorts.max` set, sftd binds them in that range instead of the kernel's ephemeral range, and fails to add a participant's candidate when every port in the range is in use. Size the range for the expected number of participants per node.

Set a range when another service with `hostNetwork` on the same node needs its own UDP ports, for example coturn, whose relay ports default to `49152-65535`:

```yaml
mediaPorts:
  min: 32768
  max: 49151
```

The two services then use separate ranges without narrowing the kernel's `net.ipv4.ip_local_port_range`, which would apply to every outgoing connection of the node. Open the range for UDP in the node's firewall. The kernel can still hand ports of the range to other sockets on the node, sftd's own internal sockets among them; sftd skips ports in use. To keep the range for sftd alone, add it to `net.ipv4.ip_local_reserved_ports`, which reserves ports from ephemeral allocation only, without narrowing the kernel's range.

# Future work

We're (ab-)using a `StatefulSet` to give each pod a stable DNS name and use
that to route call join requests to the right calling service.

Downside of `StatefulSet` is that rollouts are slow -- propoerionally to how
high you set  `terminationGracePeriodSeconds`.

However, it seems that `coredns` supports to be configured to have the same DNS
behaviour for any pods, not just pods in `StatefulSet`s.
(https://github.com/kubernetes/kubernetes/issues/47992#issuecomment-499580692)

This requires a deployer of wire to edit their cluster's CoreDNS config to set
the
[`endpoint_pod_names`](https://github.com/coredns/coredns/tree/master/plugin/kubernetes)
option which they might not have the ability to do.

If you are able to set this setting, you could use a `Deployment` instead of a
`StatefulSet`.  The benefit of a `Deployment` is that it replaces all pods at
once; such that you do not have to wait `replicaCount *
terminationGracePeriodSeconds` for a rollout to finish but just
`terminationGracePeriodSeconds`.  This drastically improves operations. We
should expose this as an option for a future release.
