---
layout: post
title: "Guarding Critical MCP Tool Calls with Time-Based One-Time Passwords"
tags: [AI, Deep Learning, Transformers, LLMs, CSIRT, Incident Response, Security Analysis]
mathjax: true
# cover-img: https://tekcookie75.github.io/assets/img/posts/2024-12-15/path.jpg
# thumbnail-img: https://tekcookie75.github.io/assets/img/posts/2024-12-15/thumb.png
# share-img: https://tekcookie75.github.io/assets/img/posts/2024-12-15/path.jpg
# comments: true
# mathjax: true
author: TekCookie75
---

Simple AI-augmented chat systems have nearly reached their limits. The real value of AI shows up when the model is given tools to interact with its environment, for example to read tickets or patch systems. These tools are announced to the model via the *Model Context Protocol* (MCP), served by so-called MCP servers. The main risk arising from this tool surface is the *unintended* execution of tools. In this post I discuss a strong guard against unintended tool calls: time-based one-time passwords (TOTP), and explain how MCP servers may implements them using a two-phase challenge-response protocol.

## The dilemma of autonomous Agentic AI

There are as many definitions of agentic AI as there are opinions, but for me it starts when an AI system can interact with its environment, i.e. read and write the state of sensors and actuators. For example, the model may be allowed to query a database for customer data or to check the status of a helpdesk ticket.

In Cyber Security specifically, possible sources and actions are for example:

- Access to SIEM logs such as Sysmon, Windows Event Logs, or logs from edge devices like firewalls
- Response actions, such as downloading a file from a remote device, blocking an indicator, or, in the worst case, isolating an entire endpoint

Leaving data exfiltration aside, reading the environment's state is more or less harmless. The (destructive) impact arises from a wrongly taken *action*. Think of an accidentally isolated domain controller. Depending on the actions the model is allowed to take, the business impact can be costly.

The fundamental problem is this: On the one hand side we want to give our AI models capable tools, on the other hand we must keep the impact under control when things go wrong.

Looking at common harnesses such as Claude Code, OpenCode, or Antigravity, this problem seems largely solved, right? They all offer sandboxing and user confirmation dialogs. When the model makes an MCP tool call, it usually asks users permission. So why this post?

The answer originates from a well-known principle: **"Never trust the client on the critical path!"**

From the perspective of the MCP server, which executes the action and changes the state of the environment, **the harness is just a client**. Decades of incidents have shown that trusting the client alone is a bad security design decision. The harness may be compromised or misconfigured, for example when the user runs Claude Code with `--dangerously-skip-permissions`. The harness may even be bypassed entirely, with an adversary talking to the MCP server directly. All these scenarios lead to the same outcome, unintended execution of a critical write tool, such as isolating a domain controller or writing to a business-critical database.

So we need a way to protect *dangerous* MCP tools such that the model can still propose their use, the human can approve it, and the agentic system can then execute it, while a *rogue* LLM or harness cannot exploit it. That is the problem this post solves.

## Using TOTP to Protect Critical Tool Calls

Take the `isolate_machine()` tool example from previous section. In agentic alert triage in a Security Operations Center (SOC) we want to act immediately. Time is a business-critical asset, just like the technical assets. So we are tempted to add an `isolate_machine` tool to our agentic arsenal. But we operate in an adversarial environment, so we must be careful. The logs the model reads are exposed to (indirect) prompt injection, hallucinations can occur due to poorly aligned context (*security spans several domains*), and operator mistakes are human nature. In short, it is only a matter of time until an endpoint is isolated unintentionally.

How can we avoid that? The answer is as old as authentication itself: guard critical MCP tools with a multi-factor authentication scheme. From the server's perspective the model and harness may call any tool, but critical tools additionally require the second factor before execution.

The simplest second factor is the **time-based one-time password (TOTP)**. The secret is held outside the harness and inside the MCP server only, so neither harness nor the model can obtain or guess it. A short-lived numeric code is derived from this secret, and only a holder of the secret can derive it. The MCP server knows the secret and can therefore validate the code.

From design perspective we split the guarding mechanism across two separate MCP tools:

1. **Action tool** — e.g., `isolate_machine(machine_id, isolation_type, comment)`. Its signature is unchanged from a normal unprotected tool call. However, calling it does *not* execute the action! It creates a pending challenge and returns a `challenge_id` to the model.
2. **Confirmation tool** — `confirm_action(challenge_id, otp)` approves a specific action. The model may still call this tool autonomously with a possibly guessed `challenge_id` from its context, but it does not know the `otp`. Without a valid TOTP the server refuses execution. If the analyst really intends the action, they read the code from an external channel (e.g. an authenticator app) and provide it. Thus, the critical action get executed.

A code extracted from the LLM's context expires naturally after a few seconds. Any code already used to confirm one challenge is permanently rejected for a second one.

![Sequence diagram of a two-phase TOTP-guarded tool call](https://tekcookie75.github.io/assets/img/posts/2026-07-05/2026-07-05-totp-guarded-tool-sequence.png)

### Insertion: How TOTP Works

TOTP is specified in [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) and builds on the HMAC-based one-time password algorithm (HOTP) from [RFC 4226](https://datatracker.ietf.org/doc/html/rfc4226), which in turn uses HMAC as defined in [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104). In essence:

1. Server and Authenticator share a secret key `K`, provisioned once.
2. Both compute a time counter `T = floor(unix_time / X)`, where `X` is the step size, which usually defaults to 30 seconds.
3. Both compute `HMAC(K, T)`
4. The result is *dynamically truncated* to a 31-bit integer and reduced modulo $10^d$, giving a d-digit code.
5. The d-digit code becomes the exchanged one time password.

Because both sides derive the same code independently from the shared secret and the clock, nothing but the code itself needs to be transmitted.

### Hardening Notes for MCP Servers

A naive TOTP check leaves a few gaps that are worth closing if implementing an actual MCP server in code.

- **Replay protection.** A code stays valid for its whole time step and any tolerated neighbour steps. Thus to avoid replay attacks, the server needs to remember every accepted `(otp, matched_step)` pair per session and rejects any duplicate. Critically, the *matched* step, not the verification-time step, is used as the replay key. This means a code that falls in the overlap of two adjacent window steps still maps to exactly one canonical step, so it can confirm exactly one challenge and no more.

- **Rate limiting.** A 6-digit code has only $10^6$ possibilities. After a configurable number of failed attempts the challenge is permanently invalidated, forcing a new challenge creation for the same action. The later will circumvent any attempt of bruteforcing the one time password.

- **Secret handling.** The TOTP secret lives in the server's environment only. It never appears in tool schemas, tool output, or the prompt. The model receives a `challenge_id` opaque handle and a human-readable message; neither contains the secret or any TOTP material. The very moment the modell context become aware of the secret, the security guarantees are considered to be broken.

- **Fail-closed default.** If the TOTP secret is not configured or valid, destructive tools are blocked by default. An operator must consciously opt into fail-open behaviour.

### Binding the Token to an Action

The scheme described so far prevents an LLM from autonomously confirming a destructive action. But there is a subtler threat: Once an analyst supplies a valid OTP for one specific action (say, "isolate DC-01"), a rogue LLM could  intercept the `challenge_id` and redirect the OTP to confirm a *different* action against a different target. The solution to this problem is described below.

When e.g., `isolate_machine` is called, the server immediately freezes the full set of action parameters — `machine_id`, `isolation_type`, `comment` — into a `ChallengeRecord` stored server-side, keyed by a cryptographically random `challenge_id`. The record also captures the submitting `session_id`, which scopes it to the originating MCP session. This mechanisms uniquely binds challenges and actions one by one.

When `confirm_action(challenge_id, otp)` is called, the server:

1. Looks up the `ChallengeRecord` for `challenge_id`.
2. Verifies the OTP as described above.
3. **Consumes** the record (single-use; subsequent calls get `CHALLENGE_EXPIRED`).
4. Dispatches to a registered executor that reads parameters exclusively from the `record.execution_data`; never from the `confirm_action` call arguments.

`confirm_action` accepts **no** target parameters. The LLM cannot modify `machine_id`, `isolation_type`, or any other action parameter at confirmation time, because those parameters are not part of the confirmation call's schema. The action the analyst approved is exactly the action that executes.

![Challenge record indirection mechanism](https://tekcookie75.github.io/assets/img/posts/2026-07-05/2026-07-05-challenge-record-binding.png)

This achieves the same security property as cryptographically binding the token to the call details (e.g. computing `HMAC(K, T || tool_name || machine_id || nonce)`), but with a simpler construction: the binding is enforced by server-side state rather than by a custom HMAC commitment. The `challenge_id` is the commit handle; the TOTP gates its redemption.

## The Trust Boundary

The harness is fully untrusted from the server's perspective. Even if it is bypassed entirely and an attacker calls `confirm_action` directly, they still need:

1. A valid `challenge_id`—which is session-scoped, so it is only resolvable from the session that created it, and
2. A valid TOTP code—which requires physical access to the shared secret.

Both conditions together provide the same assurance as a traditional two-factor login, applied at the action execution level rather than at a session boundary.

## Conclusion

We should not throw away the tools in our toolbox, nor forget the lessons of previous security breaches. TOTP is a 20-year old mechanism, but it maps cleanly onto the MCP threat model. The LLM is an untrusted principal that can propose actions but must not be able to confirm them unilaterally. At least not for critical tools may yielding business impact. 

The key design decisions in our approach are:

- **Two-phase split** — action tools create challenges; a single `confirm_action` tool redeems them. No existing tool signatures are polluted with a token parameter.
- **Server-side execution data** — action parameters are frozen at challenge creation, not passed again at confirmation. The confirmation call schema carries no target fields.
- **Replay keyed on matched step** — prevents a code from confirming two challenges even when it straddles a window boundary.
- **Fail closed by default** — an unconfigured server blocks destructive tools rather than silently allowing them.

As always, thank you for reading and stay curious!

---

## Disclaimer

The images in this blog post where generated using Claude Sonnet 4.6. Also the blog post was spell checked and grammatically improved using the same model.
