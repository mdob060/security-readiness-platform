# -*- coding: utf-8 -*-
"""AEGIS body chapters + appendices as structured blocks, in the approved format.
Block kinds: CH(chapter), S(section), P(paragraph), LIST(bullets),
FIG(image placeholder), TBL(table), CODE(monospace)."""

BODY = [
# ===================== CHAPTER 1 =====================
("CH", 1, "Introduction"),

("S", "1.1 Background of the Project"),
("P", "Web applications and the application programming interfaces behind them are now the primary way organisations deliver services, and they are also the primary target of attackers. Two very different kinds of failure threaten them. The first is the application-layer attack: injection of malicious input, cross-site scripting, path traversal, command injection, and the automated probing that precedes them. The second is the availability failure: a single reverse proxy, firewall appliance, or content-delivery network that becomes a single point of failure, so that one outage, misconfiguration, or compromise takes the whole service down."),
("P", "A single content-delivery network (CDN) illustrates both problems at once. It is a single point of failure, because a global outage of that provider makes the protected site unreachable, and it is a single point of trust, because a compromised or misconfigured edge node can alter the content that reaches users without the origin being aware. Traditional defences treat these concerns separately: a web application firewall inspects requests, a load balancer spreads traffic, and a CDN caches content, but they are rarely combined into one verifiable system, and they often still assume that anything inside the perimeter can be trusted."),
("P", "The zero-trust model rejects that assumption. Instead of trusting a request because it has crossed a perimeter, a zero-trust system authenticates, authorises, and inspects every request on every hop. AEGIS was conceived to apply this principle to the full web-delivery path and, at the same time, to remove the single points of failure that cause outages. It combines a high-availability cluster of gateways, a web application firewall with automatic virtual patching, a signed multi-edge content-delivery network, and a tamper-evident audit log into one multi-tenant platform that an administrator manages from a single live console."),
("P", "Problem statement. The core problem this project addresses is that the controls needed to protect a modern web application \u2014 request inspection, high availability, content integrity, auditable accountability, security automation and strong operator authentication \u2014 are today supplied by separate products that are each trusted implicitly and that each record evidence in stores the customer cannot independently verify. This fragmentation has three consequences. First, it leaves residual single points of failure and single points of trust between the products, such as an implicitly trusted CDN edge, that no individual product removes. Second, it makes accountability weak, because an organisation cannot prove after an incident that its own logs were not altered. Third, it places an integrated capability out of reach of academic and small-organisation settings on grounds of cost and operational complexity. No widely available, self-hostable platform unifies these controls for multiple tenants while making its own behaviour independently verifiable; that absence is the problem AEGIS sets out to solve."),
("P", "Aim and research questions. The aim of the project is therefore to demonstrate that these controls can be unified in one practical, self-hostable, multi-tenant platform without sacrificing verifiability. Three questions guide the work: whether zero-trust request inspection, high availability and signed content delivery can be combined so that the loss or compromise of any single component neither takes the service down nor allows tampered content to be served; whether every security decision can be recorded so that its integrity is independently checkable rather than merely asserted; and whether the resulting platform can be built entirely from mature open-source components so that it is reproducible on ordinary academic hardware. The objectives in Section 1.2 operationalise this aim, and Chapter 3 and the evaluation that follows answer these questions on a running system."),

("S", "1.2 Project Goal"),
("P", "The primary goal of this project is to design, implement, and evaluate AEGIS, a zero-trust, multi-CDN security platform that protects web applications against application-layer attacks while remaining available when a single component is lost, and that produces verifiable evidence of every security decision it makes."),
("P", "The supporting objectives of the project are:"),
("LIST", [
 "Zero-trust request inspection: inspect every request with a web application firewall that detects SQL injection, cross-site scripting, path traversal and command injection, classifies each detection by severity, and maps it to the corresponding MITRE ATT&CK technique.",
 "High availability: distribute traffic across a cluster of three gateways with leader election, health checking, and automatic failover, removing the single point of failure.",
 "Signed content delivery: sign every asset at the origin with Ed25519 and verify its digest, signature and freshness at the gateway before an edge is allowed to serve it.",
 "Tamper-evident auditing: append every security event and administrative action to a Merkle transparency log whose signed tree head makes any later change detectable.",
 "Automatic virtual patching: scan registered applications, prove findings with real payloads, and install positive-security virtual patches on every gateway.",
 "Multi-tenancy: isolate each organisation's networks, assets, applications, users and policy from every other tenant.",
 "Operations and mobile response: provide a security-operations agent and an Android responder application that issues cryptographically signed response commands.",
 "Verifiability: provide a live verification tool and a red-team demonstration that exercise the platform end to end on a running deployment.",
]),

("S", "1.3 Project Scope"),
("P", "The scope of this project covers the full lifecycle of a zero-trust web-protection platform: receiving traffic at a load balancer, distributing it across a gateway cluster, inspecting every request in a web application firewall, routing clean traffic to protected applications, serving static content through a signed multi-edge CDN, recording every decision in a tamper-evident log, and managing all of this through a multi-tenant web console and a companion mobile application. Classification at the request level is a binary allow-or-block decision with a severity and a mapped attack technique, and at the application level a security posture score is derived from open findings."),
("P", "The following are out of scope for the implemented system: network-layer volumetric distributed denial-of-service mitigation, which is assumed to be handled upstream; a commercial global CDN footprint, since the content-delivery network is demonstrated with a local origin and two edges; and automated offensive action against third-party hosts, as the scanner only targets applications that a tenant has registered in its own inventory. These boundaries keep the project focused on verifiable zero-trust protection rather than on infrastructure that cannot be demonstrated in an academic setting."),

("S", "1.4 Software Specification"),
("P", "AEGIS is implemented primarily in Python 3. The backend of every service is built on the FastAPI asynchronous web framework served by Uvicorn, with an asynchronous SQLAlchemy data-access layer over SQLite for local operation and PostgreSQL for the containerised deployment. The administrative console is a single-page application written in React with the Vite build tool and the Tailwind CSS framework, pre-compiled and served by the gateways."),
("P", "Traffic distribution uses HAProxy as the external load balancer, with a built-in Python failover balancer as a fallback when HAProxy is not installed. Cryptographic operations use Ed25519 signatures for content and transparency-log signing and SHA-256 digests for integrity, provided by the standard cryptographic libraries. The container stack is defined with Docker and Docker Compose, optional monitoring uses Prometheus and Grafana, and optional public exposure uses the Caddy web server for automatic HTTPS. The companion mobile application, AEGIS Responder, is built with Capacitor and packaged as an Android APK. Host-level enforcement, where enabled, uses the Linux nftables firewall. Development and testing were carried out on a Linux host."),

("S", "1.5 Hardware Configuration"),
("P", "Development and testing used a standard laptop-class machine with a multi-core x86-64 processor, 8 to 16 GB of RAM, and solid-state storage, which is sufficient to run the load balancer, the three gateway nodes, the origin, the two edges, the monitor, and a vulnerable demonstration application concurrently as separate processes or containers. Unlike a deep-learning project, AEGIS does not require a graphics processing unit; its workload is network and input-output bound rather than compute bound."),
("P", "For the high-availability demonstration the three gateways run as independent processes or containers so that one can be stopped to trigger a real failover. The companion AEGIS Responder application was tested on an Android device that pairs with the console over the local network. No specialised hardware is required, which keeps the platform reproducible on ordinary academic equipment."),

("S", "1.6 Software Description"),
("P", "The codebase is organised into clearly separated service packages under a single aegis namespace. The platform package implements the gateway: the request pipeline, the web application firewall, the vulnerability scanner, the security-operations agent, the multi-tenant API, and authentication. The origin package signs and serves authoritative content, while the edge package represents CDN edges that cache and serve that content. The cdn and core packages hold the shared zero-trust verification and cryptographic primitives, and the monitor package provides the Byzantine-fault-tolerant health monitor used by the cluster."),
("P", "The db package defines the SQLAlchemy models and the shared database used by all gateways for state synchronisation. The web package contains the pre-built React console that every gateway serves, and the labapp package is an intentionally vulnerable demonstration application used as a scan and attack target. A command-line runner starts the whole topology locally without Docker, and a verification tool and red-team demonstration script exercise the running system. The mobile application is kept in a separate package and communicates only through the gateway's mobile API."),

("S", "1.7 Network Requirements"),
("P", "AEGIS is a networked platform. The HAProxy load balancer listens on the public port and forwards to the gateway nodes, each of which listens on its own port. The origin and the two edges listen on separate ports, and the health monitor on another, so that the entire topology can run on a single host for demonstration or be distributed across hosts in a real deployment. The gateways share a single database for policy and state, which is how a virtual patch or an IP block created on one gateway takes effect on all of them."),
("P", "For protected traffic, clients reach applications through the load balancer and the active gateway using ordinary HTTP or, when the Caddy profile is enabled, HTTPS with automatically issued certificates. The platform can also discover hosts on the local network for the asset inventory. The AEGIS Responder mobile application requires network connectivity to the gateway only during pairing and when issuing a response command; the signing key it uses never leaves the device."),

("S", "1.8 Security Considerations"),
("P", "Because AEGIS is itself a security product, its own posture was a design concern. All content and audit signing uses Ed25519 keys held by the origin and the leader gateway, and the transparency log's signed tree head allows any party to detect tampering. Access to the console is governed by role-based access control, so that analyst, organisation-administrator, and super-administrator roles see and do only what their role permits, and every administrative action is written to the tamper-evident audit log."),
("P", "Multi-tenancy enforces strict isolation: a user bound to one organisation cannot read or affect another organisation's data, and the vulnerability scanner refuses any target that is not registered in the requesting tenant's own inventory. The mobile responder generates a non-exportable key inside the device and signs every command, so a stolen pairing code alone cannot issue actions. Secrets such as the database password and signing keys are generated locally and are never embedded in the source code, and sensitive values are kept out of logs and reports."),

# ===================== CHAPTER 2 =====================
("CH", 2, "System Methodology and Analysis"),

("S", "2.1 Methodology"),
("P", "The project followed an iterative and incremental methodology. Rather than attempting to build the entire platform in a single pass, each capability was developed as a vertical slice that could be run and tested on its own before being integrated: first the multi-tenant data model and authentication, then the gateway cluster and failover, then the web application firewall and the vulnerable demonstration target, then the scanner with automatic virtual patching, then the signed content-delivery network and the transparency log, and finally the security-operations agent and the mobile responder."),
("P", "Each iteration ended with verification on a running system rather than on paper. A dedicated verification tool was written early and extended throughout the project so that every new capability could be exercised automatically, and a red-team demonstration script was used to confirm that real attacks are blocked. This verification-driven approach kept the claims in this report grounded in observed behaviour and made regressions visible as soon as they were introduced."),

("S", "2.2 Literature Review"),
("P", "This section reviews the body of standards, research and practice on which AEGIS builds. The literature is organised by the themes that correspond to the platform's capabilities \u2014 zero-trust architecture, web application firewalls, content-delivery integrity, tamper-evident logging, high availability, security automation, passwordless authentication, and cloud-native operations \u2014 and the section closes by identifying the gap that this project addresses. The purpose of the review is twofold: to ground each design decision in established knowledge, and to show that the combination of capabilities AEGIS unifies has not previously been available in a single self-hostable platform."),

("S", "2.2.1 Zero-Trust Security Architecture"),
("P", "The zero-trust model abandons the traditional assumption that a network perimeter separates a trusted interior from a hostile exterior. In its place it requires that every request be authenticated, authorised and inspected on its own merits, regardless of where it originates. The model is defined authoritatively by the United States National Institute of Standards and Technology in Special Publication 800-207 [1], which sets out its tenets: resources are protected individually, access is granted per-session with least privilege, and trust is never implicit but continually evaluated. These tenets echo the classical security principles articulated by Saltzer and Schroeder [2], in particular least privilege, fail-safe defaults and complete mediation, which remain the foundation of secure system design. AEGIS adopts this posture directly: every request that reaches a gateway is treated as untrusted and is mediated by the firewall before it can reach a protected application, and even content retrieved from the platform's own delivery edges is verified rather than trusted."),

("S", "2.2.2 Web Application Firewalls and the OWASP Top 10"),
("P", "Web application firewalls (WAFs) inspect application-layer traffic to detect and block attacks such as injection, cross-site scripting and path traversal. The canonical catalogue of the risks they address is the OWASP Top 10 [3], which has shaped both industry practice and the rule sets of open-source firewalls such as the OWASP ModSecurity Core Rule Set [4]. Comparative studies of WAF solutions by Razzaq et al. [5] and Prandl et al. [6] observe that signature-based firewalls are effective against known attack classes but can be bypassed by novel or obfuscated payloads and can generate false positives that erode operator trust. The same studies note that a firewall is only one control and does not by itself provide availability or content integrity. These findings informed two decisions in AEGIS: detections are mapped to the MITRE ATT&CK framework [7] and ranked by severity so that operators can reason about them, and the firewall is paired with a scanner that proves findings with real payloads and installs positive-security virtual patches, reducing reliance on signatures alone."),

("S", "2.2.3 Content-Delivery Networks and Content Integrity"),
("P", "Content-delivery networks (CDNs) replicate content across geographically distributed edge servers to improve availability and latency, an architecture described in detail for a large commercial network by Nygren et al. [8]. Conventional CDNs, however, require the customer to trust each edge implicitly: a compromised or misconfigured edge can serve altered content without detection. The web platform's response to this risk is Subresource Integrity (SRI) [9], a W3C recommendation that lets a page declare the cryptographic digest of a resource so that a browser can reject a tampered copy. AEGIS generalises this idea on the server side: the origin signs every asset with an Ed25519 key [10], and the gateway verifies the digest, the signature and the freshness of the content before any edge is permitted to serve it, so that integrity does not depend on trusting the edge."),

("S", "2.2.4 Tamper-Evident Logging and Certificate Transparency"),
("P", "Accountability in a security system depends on logs that cannot be silently altered after the fact. The foundational construction is the Merkle hash tree [11], in which each internal node commits to the hashes of its children so that any change to a leaf changes the root. Crosby and Wallach [12] showed how to build efficient tamper-evident logs on this structure, and the technique was deployed at Internet scale in Certificate Transparency, standardised as RFC 6962 [13], to make the issuance of TLS certificates publicly auditable. AEGIS applies the same principle internally: every event and action is appended to a Merkle transparency log whose tree head is signed by the elected leader using Ed25519 [10] over SHA-256 hashes [14], so that any attempt to modify, reorder or delete history is detectable by recomputing the root. This gives the platform an audit trail whose integrity an auditor can verify independently rather than having to trust the operator."),

("S", "2.2.5 High Availability and Distributed Consensus"),
("P", "A protection system that is itself a single point of failure is of limited value, so high availability is a first-class concern. Fault-tolerant services commonly replicate state across several nodes and elect a leader to coordinate singleton duties; the understandable consensus algorithm Raft, introduced by Ongaro and Ousterhout [15], popularised a term-based leader election with health-based failover that is now widely used. AEGIS follows this pattern in a lightweight form suited to its scale: three identical gateways share one database and elect a leader by term, health checks detect the loss of the active gateway, and traffic moves to a healthy standby while a new leader is promoted, all without manual intervention. The design goal, consistent with the fail-safe-defaults principle [2], is that losing a gateway reduces capacity but never removes protection."),

("S", "2.2.6 Security Orchestration, Automation and Response"),
("P", "As the volume of security telemetry has grown, the discipline of Security Orchestration, Automation and Response (SOAR) has emerged to codify repeatable responses to common events, reducing the time between detection and action; the category was defined and surveyed by Gartner [16]. SOAR systems typically express responses as playbooks that watch for a condition and then take a bounded, auditable action. AEGIS incorporates this idea through a security-operations agent that evaluates events against configurable playbooks and proposes or takes permission-scoped actions, such as blocking an abusive source, with every action recorded in the transparency log so that automation never undermines accountability."),

("S", "2.2.7 Passwordless Authentication with FIDO2 and WebAuthn"),
("P", "Passwords remain the weakest link in many systems, being susceptible to phishing, reuse and theft. The FIDO2 project and its W3C component, the Web Authentication (WebAuthn) specification [17], address this by replacing shared secrets with public-key credentials bound to an authenticator and to the relying party's origin, so that there is no secret to phish or to steal from the server [18]. AEGIS implements WebAuthn so that operators can register platform-bound passkeys and authenticate without a password, raising the assurance of console access while retaining a conventional credential as a fallback. This directly strengthens the human-facing attack surface that firewalls and transparency logs cannot protect."),

("S", "2.2.8 Cloud-Native Deployment, Observability and Compliance"),
("P", "Modern security platforms are increasingly deployed as cloud-native workloads orchestrated by Kubernetes, whose design lineage is described by Burns et al. [19], and packaged for repeatable installation with tools such as Helm [20]. Operating such systems reliably depends on observability: Prometheus established a widely used model for metric collection and alerting [21], while distributed tracing, pioneered conceptually by Google's Dapper [22] and standardised by the vendor-neutral OpenTelemetry project [23], makes the path of a request across services visible. Alongside operational visibility, organisations must demonstrate conformance to recognised control frameworks; the NIST Cybersecurity Framework 2.0 [24] and the OWASP Application Security Verification Standard [25] are two of the most widely adopted. AEGIS embraces all four concerns: it ships Kubernetes manifests and a Helm chart, exposes Prometheus metrics and an optional OpenTelemetry tracing path, and presents a live compliance dashboard that maps the platform's real state to the NIST and OWASP frameworks rather than to a static checklist."),

("S", "2.2.9 Synthesis and Research Gap"),
("P", "Taken together, the literature shows that each capability AEGIS provides is well founded individually: zero-trust architecture [1], application-layer inspection against the OWASP risks [3], signed content delivery [9][10], Merkle-based tamper-evident logging [11][13], consensus-style high availability [15], security automation [16], passwordless authentication [17], and cloud-native operation with observability and compliance mapping [19][21][23][24]. What the literature does not describe is a single, self-hostable platform that unifies these capabilities for multiple tenants. Commercial offerings address them in isolation \u2014 a WAF here, a CDN there, a separate logging or SOAR product \u2014 each trusted implicitly and each recording evidence in provider-controlled stores that the customer cannot independently verify. This fragmentation, and its cost and opacity for academic and small-organisation settings, is the gap that AEGIS addresses. The remainder of this chapter examines the existing systems in more detail and derives the requirements and design that follow from this gap."),

("S", "2.3 Existing Systems and Commercial Solutions"),
("P", "Existing approaches to web protection typically separate the concerns that AEGIS unifies. A standalone web application firewall, whether an appliance or a cloud service such as those benchmarked in the comparative studies cited above [5][6], inspects requests but does not provide high availability of the delivery path or content-integrity guarantees. A commercial content-delivery network improves availability and latency [8] but is itself a single provider whose edges are trusted implicitly; if an edge is compromised or misconfigured, altered content can be served without detection. A load balancer removes a single point of failure for a pool of servers but performs no security inspection. Dedicated logging and SOAR products add analysis and automation but as further separate systems to integrate and fund."),
("P", "These tools are also usually opaque. They record events in provider-controlled logs that the customer cannot independently verify, and they rarely map detections to a common framework or expose the exact signature that fired. In academic and small-organisation settings they are frequently out of reach because of cost and operational complexity. The gap that AEGIS addresses, as established in the literature review, is the absence of a single, self-hostable system that combines zero-trust inspection, high availability, signed delivery, independently verifiable auditing, security automation and passwordless operator access in one multi-tenant platform."),

("S", "2.4 Proposed System"),
("P", "The proposed system, AEGIS, is a single multi-tenant platform that an organisation can self-host to protect its web applications end to end. Every request enters through a load balancer and is handled by one of three cooperating gateways. On the active gateway the request passes through the web application firewall, which either blocks it, recording a classified and attack-mapped event, or forwards it to the protected application. Static content is delivered through a zero-trust CDN in which the origin signs each asset and the gateway verifies it before an edge serves it."),
("P", "Behind the data path, the platform maintains a shared database so that all gateways enforce the same policy, a vulnerability scanner that discovers weaknesses and installs virtual patches automatically, a tamper-evident transparency log that records every event and action, a security-operations agent that assists the analyst, and a mobile responder for action on the move. The result is a system in which protection, availability, integrity, and accountability are properties of one platform rather than of four disconnected products."),

("S", "2.5 Requirement Analysis"),
("P", "The functional requirements of AEGIS are that it shall inspect and block malicious requests in real time; distribute traffic across a gateway cluster and continue serving when a gateway fails; sign content at the origin and verify it before delivery; scan registered applications and apply virtual patches; record every event and action in a tamper-evident log; isolate tenants from one another; authenticate users and enforce role-based access control; present all of this in a live console; and allow signed response actions from a mobile device."),
("P", "The non-functional requirements are security, availability, integrity, performance, usability, and verifiability. The platform must fail safe, so that the loss of a gateway degrades capacity but not protection; it must keep per-request overhead low enough for interactive use; it must present information clearly to operators of differing expertise; and, above all, it must make its own behaviour independently checkable. These requirements shaped the architecture described in Section 2.8 and the implementation described in Chapter 3."),

("S", "2.6 Feasibility Study"),
("P", "Technically, the project is feasible because it is built entirely on mature, well-documented open-source components: FastAPI and SQLAlchemy for the services, HAProxy for load balancing, React for the console, standard Ed25519 and SHA-256 primitives for cryptography, and Docker for packaging. No experimental or unavailable technology is required, and the whole topology runs on a single ordinary machine."),
("P", "Operationally, the platform is feasible because it is designed to be self-hosted and managed from one console, with a command-line runner for local use and a container stack for deployment. Economically, it is feasible because every component is free and open-source, so the only real costs are the host that runs it and the time to operate it. Legally and ethically, it is feasible because the scanner acts only on a tenant's own registered applications and the red-team demonstration attacks only the platform's own vulnerable test application, keeping all offensive activity within authorised boundaries. On all four dimensions the project is feasible."),

("S", "2.7 Risk Analysis"),
("P", "The principal risks to the project and the platform, together with the mitigations adopted, are summarised in Table 2.1. The emphasis throughout is on failing safe and on making problems visible rather than hiding them."),
("TBL", ["Risk", "Impact", "Mitigation"], [
 ["Loss of a gateway", "Reduced capacity or outage", "Three-gateway cluster with leader election, health checks and automatic failover"],
 ["Compromised CDN edge", "Malicious content served to users", "Ed25519-signed assets; gateway verifies digest, signature and freshness before serving"],
 ["Tampering with audit history", "Loss of accountability", "Append-only Merkle transparency log with a signed tree head"],
 ["Cross-tenant data exposure", "Confidentiality breach", "Strict multi-tenant isolation enforced in every query and in the scanner"],
 ["Stolen mobile pairing code", "Unauthorised response actions", "Non-exportable device key; every command cryptographically signed"],
 ["New or unknown vulnerability", "Exploitable application", "Scanner proves findings and installs positive-security virtual patches automatically"],
 ["Secret leakage", "Key or password disclosure", "Secrets generated locally, kept out of source and logs"],
], "Table 2.1: Project and platform risks with their mitigations."),

("S", "2.8 System Design"),
("P", "The design of AEGIS is layered. At the edge of the system an HAProxy load balancer receives all traffic and forwards it to a cluster of three gateways, of which one is the elected leader. Each gateway hosts the request pipeline, the web application firewall, and the APIs that the console uses. Behind the gateways sit the protected applications, the signed content-delivery network formed by the origin and its edges, and the shared database that keeps every gateway's policy and state consistent. The overall arrangement of these components and the flow of data between them are shown in Figure 2.1."),
("FIG", "architecture", "Figure 2.1: High-level system architecture of AEGIS, showing the load balancer, gateway cluster, WAF, protected applications, signed CDN, shared database and transparency log.", 5486400, 3200400),
("P", "The persistent state of the platform is modelled relationally. An organisation owns networks, and a network owns assets; an organisation also owns applications that are protected by the gateways. Security activity is recorded as findings produced by scans, threats detected by the firewall, incidents opened in response, and audit entries for every action. The entity-relationship design that underlies this state is shown in Figure 2.2."),
("FIG", "erd", "Figure 2.2: Entity-relationship diagram of the AEGIS data model.", 5486400, 3291840),
("P", "The movement of a request through the system is summarised as a data-flow diagram in Figure 2.3. A request arrives at the load balancer, is routed to the active gateway, is inspected by the firewall, and is either blocked, producing a threat record and a transparency-log entry, or forwarded to the protected application, with static content served through the verified CDN path."),
("FIG", "dfd", "Figure 2.3: Data-flow diagram of request inspection and content delivery in AEGIS.", 5486400, 3291840),
("P", "Finally, the way different users interact with the platform is captured in the use-case diagram in Figure 2.4. A super-administrator manages tenants and the cluster; an organisation administrator manages that organisation's applications and policy; a security analyst inspects threats, runs scans, and resolves incidents; and a mobile responder pairs a device and issues signed response commands. The security-operations agent acts as an internal actor that watches events and proposes or takes permission-scoped actions."),
("FIG", "usecase", "Figure 2.4: Use-case diagram of the principal AEGIS actors and functions.", 5486400, 3657600),

# ===================== CHAPTER 3 =====================
("CH", 3, "System Architecture and Implementation"),

("S", "3.1 System Architecture"),
("P", "Architecturally, AEGIS is a set of cooperating services that share one database. The gateways are identical: each can serve the console, inspect traffic, and run the scanner, but only the elected leader performs singleton duties such as signing the transparency-log tree head and driving the security-operations agent. Leadership is decided by a term-based election with health checks, so that if the leader becomes unhealthy another gateway is promoted and the term number increases. The component arrangement and the responsibilities of each service are shown in Figure 3.1."),
("FIG", "component", "Figure 3.1: Component and deployment view of the AEGIS services and their shared database.", 5486400, 3200400),
("P", "The behaviour of the firewall is best understood as a sequence. When a request reaches the active gateway, the firewall first checks allow-list and health paths, then evaluates the request against its signatures and virtual patches; a match results in a block, a classified threat record, and an appended log entry, while a clean request is forwarded to the protected application. This sequence is shown in Figure 3.2."),
("FIG", "seq_waf", "Figure 3.2: Request-processing sequence of the web application firewall.", 5486400, 3291840),
("P", "High availability is also a sequence of interactions between the load balancer, the gateways, and the shared state. The load balancer health-checks the gateways continuously; when the active gateway stops responding, traffic is moved to a healthy standby and a new leader is elected, all without manual intervention. This failover sequence is shown in Figure 3.3."),
("FIG", "seq_failover", "Figure 3.3: Gateway health-check and automatic failover sequence.", 5486400, 3291840),
("P", "Content integrity is enforced on the delivery path. The origin signs each asset with its Ed25519 key and publishes the asset together with its digest and signature; before an edge is allowed to serve the asset, the gateway verifies the digest, the signature, and the freshness of the content, and falls back to another edge or to the origin if verification fails. This zero-trust delivery sequence is shown in Figure 3.4, and the structure of the tamper-evident log that records delivery and security events is shown in Figure 3.5."),
("FIG", "seq_cdn", "Figure 3.4: Zero-trust content signing and verification sequence.", 5486400, 3291840),
("FIG", "merkle", "Figure 3.5: Structure of the Merkle transparency log with its signed tree head.", 5486400, 2743200),

("S", "3.2 Core Implementation"),
("P", "The core implementation proceeded as a series of well-defined work items, each building on the last. The main items were:"),
("LIST", [
 "Data model and authentication: defining the multi-tenant SQLAlchemy models and implementing login, sessions and role-based access control.",
 "Gateway cluster: building the three-gateway topology with leader election, health checks and automatic failover behind HAProxy.",
 "Web application firewall: implementing the signature engine for injection, scripting, traversal and command attacks, with severity and MITRE ATT&CK mapping.",
 "Vulnerability scanner and auto-fix: crawling registered applications, proving findings with real payloads, and installing positive-security virtual patches on every gateway.",
 "Zero-trust CDN: signing assets at the origin with Ed25519 and verifying digest, signature and freshness at the gateway before an edge serves them.",
 "Transparency log: appending every event and action to a Merkle tree and signing the tree head on the leader.",
 "Security-operations agent and mobile responder: adding the rules-based analyst and the signed-command Android application.",
]),
("P", "The data model and authentication layer defines the multi-tenant schema with SQLAlchemy and enforces isolation in every query: each organisation owns its networks, assets, applications, users and policy, and a caller bound to one organisation can never read or affect another's rows. Sessions are established at login, and a role \u2014 analyst, organisation administrator or super-administrator \u2014 gates every endpoint through a single dependency so that authorisation is checked uniformly rather than per handler. Passwords are stored only as salted hashes, and the optional passkey layer described in Section 3.3 binds a public-key credential to the console's origin."),
("P", "The gateway cluster runs three identical gateway processes behind HAProxy. Each gateway periodically renews a lease and publishes a heartbeat in the shared database; a term-based election designates one leader, and health checks promote a new leader when the current one stops renewing its lease, incrementing the term so that a stale leader cannot resume. Because all gateways read policy from the same database and refresh it roughly once a second, a block or patch created on one gateway is enforced on all three within about a second, which is also how the inline denial-of-service guard propagates its automatic blocks cluster-wide."),
("P", "The web application firewall inspects each request against a signature engine covering SQL injection, cross-site scripting, path traversal and command injection, together with any virtual patches the scanner has installed. A detection is classified by severity and mapped to the corresponding MITRE ATT&CK technique before the request is blocked, a threat record is written, and an entry is appended to the transparency log; a clean request is forwarded to the protected application. A per-application sliding-window rate limiter and the inline denial-of-service guard sit in the same path, so that volumetric abuse is handled alongside signature detection."),
("P", "The vulnerability scanner crawls each registered application and proves findings with real payloads rather than by pattern-matching responses: it injects SQL-injection, cross-site-scripting, traversal, command-injection and open-redirect vectors, checks for default credentials, exposed files and weak security headers, and records each confirmed finding with its severity, CVSS score and CWE identifier. For every finding it installs a positive-security virtual patch on all gateways and then re-scans to confirm that the weakness is closed, so that remediation is demonstrated and not assumed."),
("P", "The zero-trust content-delivery path is implemented by having the origin sign each asset with its Ed25519 key and publish the asset together with its digest and signature. Before an edge is permitted to serve an asset, the gateway verifies the digest, the signature and the freshness of the content; if verification fails it falls back to another edge or to the origin, so a compromised or stale edge cannot deliver tampered content. The transparency log that records delivery and security events is an append-only Merkle tree whose root is recomputed on every append and whose signed tree head is produced by the leader, allowing any later modification, reordering or deletion of history to be detected."),
("P", "The administrative console presents all of these capabilities in one place. The command centre summarises the security posture, request volume, blocked attacks, open incidents and gateway health at a glance, as shown in Figure 3.6. The posture score is computed from open findings weighted by severity, and a virtual patch raises it as soon as it is applied."),
("FIG", "d_dashboard", "Figure 3.6: The AEGIS security command centre showing live cluster, traffic and incident data.", 5486400, 3429000),
("P", "The web application firewall page shows the signatures that are active, the virtual patches that the scanner has installed, and the IP blocks currently in force, with each tenant's enforcement mode. Because policy lives in the shared database, a block or a patch created on one gateway is enforced on all three. The firewall page is shown in Figure 3.7."),
("FIG", "d_waf", "Figure 3.7: The web application firewall and virtual-patching page.", 5486400, 3429000),
("P", "The vulnerability scanner crawls each registered application, injects real SQL-injection, cross-site-scripting, traversal, command-injection and open-redirect payloads, checks for default credentials, exposed files and weak headers, and then virtual-patches every finding on the gateways and re-scans to confirm. A completed scan with its findings and security score is shown in Figure 3.8."),
("FIG", "d_scanner", "Figure 3.8: The autonomous vulnerability scanner with automatic virtual patching.", 5486400, 3429000),

("S", "3.3 Advanced Security Capabilities"),
("P", "Beyond the core platform, AEGIS implements a set of advanced capabilities that align it with the standards and practices surveyed in the literature review. Each capability is a working, tested part of the system rather than a mock-up; where a capability depends on an external service or a platform component that is not present in a given environment, it is designed to remain dormant and to report its status honestly rather than to fabricate data. The principal advanced capabilities are described below."),

("S", "3.3.1 Threat Intelligence and IP Reputation"),
("P", "The platform builds a reputation dossier for every source address from its own security telemetry, aggregating the events a source has generated across all tenants into an explainable verdict \u2014 benign, low, suspicious or malicious \u2014 together with the MITRE ATT&CK techniques observed, the tenants targeted and the first and last time the source was seen. This cross-tenant view, shown in Figure 3.9, lets an analyst reason about an attacker's behaviour rather than about isolated requests. The reputation engine can optionally be enriched by external threat-intelligence feeds (AbuseIPDB and AlienVault OTX): when an API key is configured, a source's reputation is augmented with third-party confidence scores; when no key is present the integration remains dormant and contributes nothing, so the platform never displays external data it did not actually receive."),
("FIG", "d_threatintel", "Figure 3.9: The threat-intelligence and IP-reputation console, showing per-source dossiers and external-feed status.", 5486400, 3429000),

("S", "3.3.2 Security Orchestration and Automated Response (SOAR)"),
("P", "Following the SOAR model surveyed in Section 2.2.6, AEGIS lets an administrator define response playbooks that watch for a condition \u2014 for example a burst of blocked requests from one source, or a spike in a particular attack class \u2014 and then take a bounded, auditable action such as blocking the source for a set period. Playbooks are configured per application and can be enabled, disabled or overridden individually. Every automated action is written to the Merkle transparency log with its triggering rule, so that automation is always attributable. The SOAR configuration and its recent actions are shown in Figure 3.10."),
("FIG", "d_soar", "Figure 3.10: The SOAR automated-response page with its configurable playbooks.", 5486400, 3429000),

("S", "3.3.3 Passwordless Authentication with Passkeys"),
("P", "To strengthen operator access, AEGIS implements the W3C Web Authentication standard described in Section 2.2.7. An operator can register one or more platform-bound passkeys and subsequently sign in without a password, using the authenticator's public-key credential; a conventional password remains available as a fallback. Because the private key never leaves the authenticator and the credential is bound to the platform's origin, this defends the console against phishing and credential theft. The passkey registration and sign-in flow is shown in Figure 3.11."),
("FIG", "d_passkey", "Figure 3.11: Passwordless passkey (WebAuthn) registration for console operators.", 5486400, 3429000),

("S", "3.3.4 Inline Denial-of-Service Protection"),
("P", "The gateways include an inline denial-of-service guard that complements the firewall's per-application rate limiter. The guard observes the request rate from each source within a sliding window and, when a source crosses a configurable threshold, records it once and installs a cluster-wide block through the shared database, so that every gateway refuses the abusive source within approximately one second rather than each gateway reacting independently. The threshold, window and block duration are tunable from the console, and the automatic blocks appear in the firewall and audit views like any other action. This provides application-layer volumetric protection that was previously listed only as future work."),

("S", "3.3.5 Live Compliance Posture"),
("P", "AEGIS presents a live compliance dashboard that maps the platform's actual runtime state to the NIST Cybersecurity Framework 2.0 and to OWASP controls, as introduced in Section 2.2.8. Each control is evaluated against real signals \u2014 whether applications are in enforcing mode, whether scans have run, how many operators use multi-factor or passkey authentication, whether the transparency log verifies, and so on \u2014 and is reported as pass, partial or fail with the evidence that produced the verdict. The dashboard deliberately shows genuine gaps rather than a uniformly green result, so that it functions as an honest posture assessment. It is shown in Figure 3.12."),
("FIG", "d_compliance", "Figure 3.12: The live compliance dashboard mapping real platform state to NIST CSF and OWASP controls.", 5486400, 3429000),

("S", "3.3.6 Observability: Metrics and Distributed Tracing"),
("P", "For operational visibility the platform exposes a Prometheus-format metrics endpoint that publishes the security posture score, request and block counters, open incidents and findings, active IP blocks and per-gateway health, together with a ready-made Grafana dashboard. The endpoint is protected by the administrator bearer token. In addition, an opt-in OpenTelemetry tracing path can be enabled by configuration: when an OTLP endpoint is set, each gateway instruments its request handling so that every request becomes a span with its route, method and status, and the W3C trace context is propagated across the cluster. When tracing is not configured it imposes no overhead. Together these implement the observability practices surveyed in Section 2.2.8."),

("S", "3.3.7 Cloud-Native Deployment and Operations"),
("P", "The platform is packaged for cloud-native deployment with a complete set of Kubernetes manifests and a parameterised Helm chart that together provision the gateway cluster, the database, the services and their configuration. Database schema changes are managed with Alembic migrations generated from the data model, so that a deployment can be upgraded in a controlled, reversible way rather than by recreating the schema. Secrets can be supplied as a chart-managed secret for development or, for production, through externally managed mechanisms \u2014 Bitnami Sealed Secrets, the External Secrets Operator, or file-mounted secrets \u2014 so that no cleartext secret need ever be committed. A continuous-integration pipeline runs the automated test suite, the console build, the manifest validation and the migration check on every change."),

("S", "3.3.8 Mobile Responder"),
("P", "Finally, the AEGIS Responder is a companion Android application, built with Capacitor, that lets an analyst act on the move. A device is paired to the platform with a short-lived code, after which it holds a non-exportable key and issues cryptographically signed response commands, so that a stolen pairing code alone cannot authorise actions. The application is prepared for release signing so that it can be distributed as a signed package. The mobile responder is shown in Figure 3.13."),
("FIG", "d_mobile", "Figure 3.13: The AEGIS Responder Android application for signed response actions.", 5486400, 3429000),

("S", "3.4 Testing and Verification"),
("P", "Verification was treated as a first-class activity throughout the project rather than as a final step, in keeping with the methodology described in Section 2.1. Testing was carried out at three complementary levels: an automated unit and integration test suite, a set of end-to-end resilience and security experiments, and a live verification tool and red-team demonstration run against a running deployment. The aim at every level was to keep the claims in this report grounded in observed behaviour."),
("P", "At the first level, the platform is covered by an automated test suite of more than one hundred tests executed with the pytest framework. The suite exercises authentication and role-based access control, multi-tenant isolation, the firewall signatures, the scanner and automatic virtual patching, the transparency log, the metrics and compliance endpoints, the inline denial-of-service guard, the external threat-intelligence parsing, the database migrations and the file-mounted secret loading, among others. The current suite reports one hundred and twelve passing tests, with a small number skipped where an optional dependency is absent."),
("P", "At the second level, a suite of ten resilience and security experiments injects real faults into a running laboratory cluster and measures the outcome. These experiments, summarised in Table 3.1, cover content-delivery failover, content tampering, invalid signatures, replay and downgrade attacks, single and cascading gateway failover, split-brain avoidance, simultaneous multi-component failure, load with and without verification, and audit-log integrity. Each experiment reports measured metrics \u2014 availability, detection and failover times, continuity and throughput \u2014 so that resilience is quantified rather than asserted."),
("TBL", ["Experiment", "Fault injected", "Expected outcome"], [
 ["E1 CDN failover", "Primary edge stopped", "Requests served by the other edge; failover time measured"],
 ["E2 Tamper detection", "Content altered after signing", "Every tampered response rejected"],
 ["E3 Invalid signature", "Forged or untrusted key", "Every forged or untrusted response rejected"],
 ["E4 Replay and downgrade", "Old signed response re-sent", "Stale and rolled-back content refused"],
 ["E5 / E6 Gateway failover", "Active gateway, then its successor, stopped", "Traffic moves to the next gateway; new leader elected"],
 ["E7 Split-brain", "Repeated leadership probes", "At most one leader per term"],
 ["E8 Multi-failure", "Edge and gateway down together", "Service continues while any edge and gateway remain"],
 ["E9 Load test", "High concurrent request load", "No false security rejections; overhead measured"],
 ["E10 Log integrity", "Entry modified, rewritten, deleted", "Every modification detected by the Merkle root"],
], "Table 3.1: The ten resilience and security experiments and their expected outcomes."),
("P", "At the third level, a live verification tool exercises the gateways, firewall, scanner with automatic patching, transparency log and failover on a running deployment and reports the result of each check, and a red-team demonstration launches real injection, scripting, traversal and command-injection attacks at the platform's own vulnerable test application and confirms that they are blocked. The screenshots and figures throughout this report were produced by this running system. The continuous-integration pipeline re-runs the automated suite together with the console build, the Kubernetes and Helm validation and the migration check on every change, so that a regression in any of these is surfaced immediately. One end-to-end resilience experiment is known to be sensitive to scheduling jitter under heavy load and can occasionally require a re-run; this is a property of the timing measurement rather than of the platform's behaviour, and it is reported here transparently."),

("S", "3.5 Scope for Future Enhancements"),
("P", "Several enhancements would extend the platform beyond its current scope. These are described here as future work and are not claimed as finished features; a number of items previously listed as future work \u2014 application-layer volumetric protection, security automation, passwordless authentication, observability and cloud-native packaging \u2014 have since been implemented and are described in Section 3.3."),
("LIST", [
 "A geographically distributed edge footprint, so that the signed-CDN path is exercised across real network distance rather than on a single host.",
 "Machine-learning-assisted anomaly detection to complement the signature engine, extending the platform's existing statistical anomaly scoring toward trained models for novel attacks.",
 "A full large-language-model backend for the security-operations agent, which currently runs as a deterministic rules engine when no model is configured.",
 "Network-layer volumetric denial-of-service mitigation below the application layer, to complement the inline application-layer guard now implemented.",
 "Federation of transparency logs across organisations for cross-tenant verifiability.",
 "Expanded mobile response actions and push notifications for the AEGIS Responder application.",
]),

# ===================== CHAPTER 4 =====================
("CH", 4, "Project Management"),

("S", "4.1 Project Plan"),
("P", "The project was planned as a sequence of phases aligned with the iterative methodology described in Section 2.1. The first phase established the multi-tenant data model, authentication and the console shell. The second phase built the gateway cluster and proved automatic failover. The third phase implemented the web application firewall and the vulnerable demonstration target. The fourth phase added the vulnerability scanner with automatic virtual patching. The fifth phase delivered the zero-trust content-delivery network and the transparency log. The sixth phase added the security-operations agent and the mobile responder, and the final phase was dedicated to verification, the red-team demonstration, documentation and this report."),
("P", "Each phase produced a runnable increment that was verified before the next phase began, which kept risk low and ensured that an integrated, working system existed at every milestone rather than only at the end."),

("S", "4.2 Gantt Chart"),
("P", "The schedule of these phases across the project period is shown as a Gantt chart in Figure 4.1. The phases overlap where later work could begin before earlier work was fully complete, for example where firewall development began while the cluster was still being hardened."),
("FIG", "gantt", "Figure 4.1: Gantt chart of the AEGIS project schedule.", 5486400, 3291840),

("S", "4.3 Budget and Cost Estimation"),
("P", "AEGIS is built entirely on free and open-source software, so the project incurred no licensing cost. The realistic cost of building and running the platform is therefore dominated by the computing resources used for development and by the effort invested. An indicative estimate for an academic deployment is given in Table 4.1; all monetary figures are approximate and are provided only to illustrate the order of magnitude."),
("TBL", ["Item", "Basis", "Estimated cost"], [
 ["Software licences", "FastAPI, SQLAlchemy, HAProxy, React, Docker, Caddy (open-source)", "0"],
 ["Development machine", "Existing laptop-class host", "0 (already owned)"],
 ["Container host (optional)", "Single small cloud VM, monthly", "Low (≈ 10–20 USD/month)"],
 ["Android test device", "Existing phone for AEGIS Responder", "0 (already owned)"],
 ["TLS certificates", "Automatically issued by Caddy / Let's Encrypt", "0"],
 ["Developer effort", "One final-year student across the project period", "Academic (in-kind)"],
], "Table 4.1: Indicative budget and cost estimation for AEGIS."),

("S", "4.4 Legal and Ethical Considerations"),
("P", "Because AEGIS includes offensive capabilities in the form of a vulnerability scanner and a red-team demonstration, legal and ethical boundaries were built into the design rather than left to policy. The scanner only acts on applications that a tenant has explicitly registered in its own inventory, and the red-team demonstration attacks only the platform's own intentionally vulnerable test application. No third-party system is ever targeted."),
("P", "The platform processes security telemetry, so data-protection and privacy principles were respected: sensitive values such as credentials and keys are kept out of logs and reports, access is governed by role-based access control, and tenants are strictly isolated. All third-party components are used under their open-source licences. The project is intended for authorised, educational and defensive use, and its design discourages misuse by keeping every action attributable in the tamper-evident audit log."),

# ===================== CHAPTER 5 =====================
("CH", 5, "Project Outcome and Benefits"),

("S", "5.1 Key Achievements"),
("P", "The project delivered a working zero-trust, multi-CDN security platform that meets the goal and objectives set out in Section 1.2. A three-gateway cluster distributes traffic and fails over automatically when a gateway is lost; a web application firewall inspects every request and blocks injection, scripting, traversal and command attacks with severity and MITRE ATT&CK mapping; a vulnerability scanner proves findings with real payloads and installs virtual patches on every gateway; a zero-trust CDN signs and verifies content; and a Merkle transparency log makes the history of events tamper-evident."),
("P", "The platform was also extended with a set of advanced capabilities that align it with current standards and practice: a cross-tenant threat-intelligence and reputation engine with optional external feeds, SOAR automated-response playbooks, passwordless passkey authentication, an inline cluster-wide denial-of-service guard, a live NIST and OWASP compliance dashboard, Prometheus metrics with optional OpenTelemetry tracing, cloud-native Kubernetes and Helm packaging with database migrations and externally managed secrets, and a continuous-integration pipeline. These are described in Section 3.3 and are working, tested parts of the system."),
("P", "These achievements were demonstrated, not merely asserted. A live verification tool exercises the gateways, firewall, scanner with automatic patching, transparency log and failover on a running deployment, and a red-team demonstration launches real web attacks at the platform and confirms that they are blocked; an automated suite of more than one hundred tests and ten resilience experiments covers the behaviour described in Chapter 3. The screenshots and figures in this report were produced by the running system."),

("S", "5.2 Benefits to Stakeholders"),
("P", "For an organisation, AEGIS brings protection, availability, integrity and accountability together in one self-hostable platform, removing the single points of failure and single points of trust that individual products leave in place. For a security administrator, it provides a single console that turns raw events into clear, attributable information and lets policy be applied consistently across the whole cluster. For a security analyst, it accelerates investigation through the operations agent and the mapped, severity-ranked threat view, and it shortens the path from discovering a weakness to patching it. For end-users of the protected applications, it means fewer outages and stronger assurance that the content they receive is authentic."),

("S", "5.3 ROI Analysis"),
("P", "Because the platform is built on free and open-source software, its return on investment is favourable in qualitative terms: the main investment is effort rather than licence fees, and the return is the avoidance of the costs associated with the failures it prevents, namely outages, undetected content tampering, successful web attacks, and the inability to prove what happened after an incident. For an academic or small-organisation setting, where commercial equivalents are often unaffordable, the ability to self-host an integrated system of this kind at near-zero software cost is itself a significant return."),
("P", "The investment is also reusable. The same platform protects multiple tenants, so the effort of building and operating it is amortised across every organisation and application it defends, which improves the return as the platform is applied more widely."),

("S", "5.4 Recommendations for Future Projects"),
("P", "Future projects building on AEGIS are encouraged to begin, as this project did, with a verification tool, so that every capability can be exercised automatically from the start and claims remain grounded in observed behaviour. Keeping each capability as an independently runnable slice proved valuable and is recommended."),
("P", "Beyond process, the most promising technical directions are those listed in Section 3.5: a distributed edge footprint, machine-learning-assisted anomaly detection, a full language-model backend for the operations agent, network-layer volumetric denial-of-service mitigation to complement the application-layer guard already implemented, and cross-organisation federation of transparency logs. Each of these extends a capability that already exists in the platform rather than starting from scratch."),

("S", "5.5 Conclusion"),
("P", "AEGIS demonstrates that zero-trust request inspection, high availability, signed content delivery and independently verifiable auditing can be combined in one practical, self-hostable platform rather than being left to four disconnected products. By treating every request as untrusted, by running three gateways instead of one, by signing content at the origin and verifying it before delivery, and by recording every decision in a tamper-evident log, the platform removes the single points of failure and single points of trust that undermine conventional web defences."),
("P", "The system was built on mature open-source components, kept within clear legal and ethical boundaries, and verified on a running deployment with a red-team demonstration. It meets the goal and objectives defined at the outset and provides a solid foundation for the future enhancements identified in this report. As a final-year project it has been both a technical undertaking and a demonstration of applied zero-trust security principles learned during the Bachelor of Computer Science (Hons) in Network Technology and Cybersecurity at Lincoln University College."),
]

# ===================== REFERENCES =====================
REFERENCES = [
("REFHEAD", "References"),
("REF", 1, "S. Rose, O. Borchert, S. Mitchell, and S. Connelly, \u201cZero Trust Architecture,\u201d NIST Special Publication 800-207, National Institute of Standards and Technology, Gaithersburg, MD, Aug. 2020."),
("REF", 2, "J. H. Saltzer and M. D. Schroeder, \u201cThe protection of information in computer systems,\u201d Proceedings of the IEEE, vol. 63, no. 9, pp. 1278\u20131308, Sep. 1975."),
("REF", 3, "OWASP Foundation, \u201cOWASP Top 10 \u2013 2021: The Ten Most Critical Web Application Security Risks,\u201d 2021. [Online]. Available: https://owasp.org/Top10/"),
("REF", 4, "OWASP Foundation, \u201cOWASP ModSecurity Core Rule Set (CRS), v3,\u201d 2023. [Online]. Available: https://coreruleset.org/"),
("REF", 5, "A. Razzaq, A. Hur, S. Shahbaz, M. Masood, and H. F. Ahmad, \u201cCritical analysis on web application firewall solutions,\u201d in Proc. IEEE 11th Int. Symp. on Autonomous Decentralized Systems (ISADS), Mexico City, 2013, pp. 1\u20136."),
("REF", 6, "S. Prandl, M. Lazarescu, and D.-S. Pham, \u201cA study of web application firewall solutions,\u201d in Information Systems Security (ICISS 2015), Lecture Notes in Computer Science, vol. 9478, Springer, 2015, pp. 501\u2013510."),
("REF", 7, "The MITRE Corporation, \u201cMITRE ATT&CK\u00ae: A globally-accessible knowledge base of adversary tactics and techniques,\u201d 2024. [Online]. Available: https://attack.mitre.org/"),
("REF", 8, "E. Nygren, R. K. Sitaraman, and J. Sun, \u201cThe Akamai network: A platform for high-performance Internet applications,\u201d ACM SIGOPS Operating Systems Review, vol. 44, no. 3, pp. 2\u201319, Jul. 2010."),
("REF", 9, "W3C, \u201cSubresource Integrity,\u201d W3C Recommendation, 23 Jun. 2016. [Online]. Available: https://www.w3.org/TR/SRI/"),
("REF", 10, "D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, and B.-Y. Yang, \u201cHigh-speed high-security signatures,\u201d Journal of Cryptographic Engineering, vol. 2, no. 2, pp. 77\u201389, 2012."),
("REF", 11, "R. C. Merkle, \u201cA digital signature based on a conventional encryption function,\u201d in Advances in Cryptology \u2014 CRYPTO \u201987, Lecture Notes in Computer Science, vol. 293, Springer, 1988, pp. 369\u2013378."),
("REF", 12, "S. A. Crosby and D. S. Wallach, \u201cEfficient data structures for tamper-evident logging,\u201d in Proc. 18th USENIX Security Symposium, Montreal, 2009, pp. 317\u2013334."),
("REF", 13, "B. Laurie, A. Langley, and E. Kasper, \u201cCertificate Transparency,\u201d RFC 6962, Internet Engineering Task Force, Jun. 2013."),
("REF", 14, "National Institute of Standards and Technology, \u201cSecure Hash Standard (SHS),\u201d FIPS PUB 180-4, Aug. 2015."),
("REF", 15, "D. Ongaro and J. Ousterhout, \u201cIn search of an understandable consensus algorithm,\u201d in Proc. 2014 USENIX Annual Technical Conference, Philadelphia, PA, 2014, pp. 305\u2013319."),
("REF", 16, "Gartner, Inc., \u201cMarket Guide for Security Orchestration, Automation and Response Solutions,\u201d Gartner Research, 2020."),
("REF", 17, "W3C, \u201cWeb Authentication: An API for accessing Public Key Credentials \u2013 Level 2,\u201d W3C Recommendation, 8 Apr. 2021. [Online]. Available: https://www.w3.org/TR/webauthn-2/"),
("REF", 18, "FIDO Alliance, \u201cFIDO2: WebAuthn and CTAP,\u201d 2023. [Online]. Available: https://fidoalliance.org/fido2/"),
("REF", 19, "B. Burns, B. Grant, D. Oppenheimer, E. Brewer, and J. Wilkes, \u201cBorg, Omega, and Kubernetes,\u201d Communications of the ACM, vol. 59, no. 5, pp. 50\u201357, May 2016."),
("REF", 20, "Cloud Native Computing Foundation, \u201cHelm: The package manager for Kubernetes,\u201d 2024. [Online]. Available: https://helm.sh/"),
("REF", 21, "B. Brazil, Prometheus: Up & Running, 2nd ed. Sebastopol, CA: O\u2019Reilly Media, 2022."),
("REF", 22, "B. H. Sigelman et al., \u201cDapper, a large-scale distributed systems tracing infrastructure,\u201d Google Technical Report dapper-2010-1, Apr. 2010."),
("REF", 23, "Cloud Native Computing Foundation, \u201cOpenTelemetry Specification,\u201d 2024. [Online]. Available: https://opentelemetry.io/docs/specs/otel/"),
("REF", 24, "National Institute of Standards and Technology, \u201cThe NIST Cybersecurity Framework (CSF) 2.0,\u201d NIST CSWP 29, Feb. 2024."),
("REF", 25, "OWASP Foundation, \u201cOWASP Application Security Verification Standard (ASVS) 4.0.3,\u201d 2021. [Online]. Available: https://owasp.org/www-project-application-security-verification-standard/"),
("REF", 26, "R. T. Fielding, \u201cArchitectural styles and the design of network-based software architectures,\u201d Ph.D. dissertation, Univ. of California, Irvine, 2000."),
("REF", 27, "FIRST.org, \u201cCommon Vulnerability Scoring System (CVSS) v3.1 Specification,\u201d 2019. [Online]. Available: https://www.first.org/cvss/"),
("REF", 28, "The MITRE Corporation, \u201cCommon Weakness Enumeration (CWE),\u201d 2024. [Online]. Available: https://cwe.mitre.org/"),
("REF", 29, "S. Sidiropoulos, \u201cAbuseIPDB: IP address abuse reporting and reputation,\u201d 2024. [Online]. Available: https://www.abuseipdb.com/"),
("REF", 30, "AT&T Cybersecurity, \u201cAlienVault Open Threat Exchange (OTX),\u201d 2024. [Online]. Available: https://otx.alienvault.com/"),
("REF", 31, "Bitnami, \u201cSealed Secrets for Kubernetes,\u201d 2024. [Online]. Available: https://github.com/bitnami-labs/sealed-secrets"),
("REF", 32, "External Secrets Operator, \u201cExternal Secrets Operator documentation,\u201d 2024. [Online]. Available: https://external-secrets.io/"),
]

# ===================== APPENDICES =====================
APPENDICES = [
("APP", "Appendix A: Application Screenshots"),
("P", "This appendix presents additional screenshots captured from the running AEGIS platform."),
("FIG", "d_orgs", "Figure A.1: Multi-tenant organisations, each fully isolated with its own policy.", 5486400, 3429000),
("FIG", "d_networks", "Figure A.2: Organisation networks and assets with trust levels.", 5486400, 3429000),
("FIG", "d_incidents", "Figure A.3: Security incidents opened automatically, with MITRE ATT&CK mapping and a containment timeline.", 5486400, 3429000),
("FIG", "d_translog", "Figure A.4: The Merkle transparency log with its Ed25519 signed tree head.", 5486400, 3429000),
("FIG", "d_audit", "Figure A.5: The tamper-evident audit trail of administrative actions.", 5486400, 3429000),
("FIG", "d_agent", "Figure A.6: The security-operations agent answering a live question about threats and gateway health.", 5486400, 3429000),
("FIG", "d_scan_detail", "Figure A.7: A completed vulnerability scan with findings, blocked payloads and security score.", 5486400, 3429000),
("FIG", "d_mobile", "Figure A.8: The AEGIS Responder mobile application pairing screen.", 2743200, 5486400),

("APP", "Appendix B: Database Schema"),
("P", "The following is a simplified view of the core AEGIS data model as defined with SQLAlchemy. It shows the principal tables and the relationships that enforce multi-tenancy and record security activity."),
("CODE", """Organization(id, slug, name, sector, tier, waf_mode, color, created_at)
Network(id, org_id -> Organization, name, cidr, trust_level)
Asset(id, network_id -> Network, name, kind, risk)
App(id, org_id -> Organization, slug, name, upstream, waf_mode,
    rate_limit, enabled, public_path)
Scan(id, org_id, target_type, target_id, route, status,
     score, started_at, finished_at)
Finding(id, target_type, target_id, check, severity, cvss, cwe,
        attack, endpoint, param, evidence, fix, status, patch_id)
Threat(id, org_id, signature, severity, mitre_technique,
       source_ip, created_at)
Incident(id, org_id, title, status, mitre, opened_at)
WafBlock(id, org_id, cidr, reason, created_at)
Patch(id, finding_id -> Finding, kind, endpoint, param, note)
AuditEntry(id, actor, action, details, gateway, created_at)
User(id, org_id, username, role, password_hash)
Device(id, org_id, name, public_key, paired_at)"""),

("APP", "Appendix C: API Endpoint (Simplified)"),
("P", "The following simplified excerpt shows the gateway endpoint that starts a vulnerability scan. It illustrates the role check, the multi-tenant guard that refuses targets outside the caller's organisation, and the limit on concurrent scans."),
("CODE", """@router.post(\"/scans\")
async def start_scan(body: ScanBody, request, p = Depends(principal)):
    p.need(\"analyst\")                      # role-based access control
    st = P(request)
    async with st.node.db.sessions() as s:
        obj = await s.get(TARGET_MODELS[body.target_type],
                          body.target_id)
    # multi-tenant guard: target must be in the caller's organisation
    if obj is None or (p.org_id is not None and obj.org_id != p.org_id):
        raise HTTPException(404, \"target not found in your organization\")
    if await _running_scans(st, obj.org_id) >= 3:
        raise HTTPException(429, \"3 scans already running\")
    sid = await st.platform.start_scan(obj.org_id, body.target_type,
                                       body.target_id, body.route,
                                       p.username)
    return {\"scan_id\": sid}"""),

("APP", "Appendix D: Requirements File (requirements.txt)"),
("P", "The core Python dependencies of the AEGIS backend are listed below. The platform deliberately relies on a small set of well-maintained libraries."),
("CODE", "__REQUIREMENTS__"),

("APP", "Appendix E: Evaluation Summary"),
("P", "The platform is evaluated by a live verification tool that exercises the running system end to end. It confirms that the gateway cluster is healthy, that the firewall blocks real attacks, that the scanner discovers and virtually patches vulnerabilities, that the transparency log verifies, and that traffic fails over automatically when a gateway is stopped. A representative summary of the checks is given in Table E.1."),
("TBL", ["Capability checked", "Method", "Result"], [
 ["Gateway cluster health", "Query all three gateways and the leader", "All gateways healthy; leader elected"],
 ["WAF blocking", "Inject real SQLi / XSS / traversal / command payloads", "Malicious requests blocked and logged"],
 ["Scanner and auto-fix", "Scan the test application and apply virtual patches", "Findings proven and virtually patched"],
 ["Content integrity", "Verify asset digest, signature and freshness", "Only signed, fresh content served"],
 ["Transparency log", "Verify the Merkle tree against its signed head", "Integrity verified"],
 ["Automatic failover", "Stop the active gateway and observe routing", "Traffic moved to a healthy gateway"],
], "Table E.1: Summary of live verification checks and their results."),
("P", "These results confirm that the capabilities described in this report are present and working on the running platform and are not simulated."),

("APP", "Appendix F: Advanced Technology Excerpts"),
("P", "This appendix presents short, representative excerpts from the advanced capabilities described in Section 3.3. They are simplified for readability but reflect the real implementation; sensitive values such as keys and passwords never appear in source or configuration."),
("P", "F.1 Inline denial-of-service guard. The guard reports a flooding source exactly once when it crosses the threshold within the sliding window, after which the gateway installs a cluster-wide block:"),
("CODE", """def check(self, ip, now=None):
    now = now or time.time()
    q = self.hits[ip]
    q.append(now)
    while q and q[0] < now - self.window:      # slide the window
        q.popleft()
    if len(q) >= self.threshold and ip not in self.tripped:
        self.tripped[ip] = now                 # report the flood once
        return True
    return False"""),
("P", "F.2 Live compliance mapping. Each control is evaluated against the platform's real state and returns a status with the evidence behind it, so the dashboard reflects genuine posture:"),
("CODE", """Control(\"PR.AA\", \"Identity & access\", lambda s: (
    \"pass\" if s[\"passkey_users\"] > 0 and s[\"mfa_users\"] > 0
    else \"partial\" if s[\"mfa_users\"] > 0 else \"fail\",
    f\"{s['mfa_users']} MFA / {s['passkey_users']} passkey users\"))
Control(\"RC.CO\", \"Audit integrity\", lambda s: (
    \"pass\" if s[\"log_verified\"] else \"fail\",
    f\"transparency log verified: {s['log_verified']}\"))"""),
("P", "F.3 Opt-in OpenTelemetry tracing. Tracing is enabled only when an exporter or endpoint is configured, so it imposes no cost by default:"),
("CODE", """def setup_tracing(app, service_name=\"aegis-gateway\", exporter=None):
    if exporter is None and not enabled():
        return None                            # dormant unless configured
    provider = build_provider(service_name, exporter)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
    app.state.tracer_provider = provider
    return provider"""),
("P", "F.4 External threat-intelligence feed. A provider parses a third-party response into a normalised verdict and fails soft, so an unreachable feed degrades to \u201cno external data\u201d rather than breaking reputation scoring:"),
("CODE", """async def lookup(self, ip, client):
    try:
        r = await client.get(f\"https://{self.host}/api/v2/check\",
                             params={\"ipAddress\": ip, \"maxAgeInDays\": 90},
                             headers={\"Key\": self.key})
        if r.status_code != 200:
            return None
        d = r.json().get(\"data\", {})
    except (httpx.HTTPError, ValueError):
        return None                            # fail soft
    score = int(d.get(\"abuseConfidenceScore\", 0) or 0)
    return FeedVerdict(\"abuseipdb\", score, f\"{d.get('totalReports',0)} reports\")"""),
("P", "F.5 Externally managed secrets. The Helm chart renders no cleartext secret when an externally managed one (Sealed Secrets or the External Secrets Operator) is supplied:"),
("CODE", """# values.yaml
secrets:
  create: true            # false -> use an external Secret instead
  secretName: aegis-secrets

# template core.yaml
{{- if .Values.secrets.create }}
apiVersion: v1
kind: Secret
metadata: { name: {{ .Values.secrets.secretName }} }
# ... stringData rendered only in this branch ...
{{- end }}"""),
]
