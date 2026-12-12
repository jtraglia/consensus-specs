# EIP-7805 -- Optimistic Sync

*Note*: This document is a work-in-progress for researchers and implementers.

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Introduction](#introduction)
- [Mechanisms](#mechanisms)
  - [How to optimistically import payloads](#how-to-optimistically-import-payloads)
    - [How to track inclusion list satisfaction](#how-to-track-inclusion-list-satisfaction)

<!-- mdformat-toc end -->

## Introduction

This document specifies the EIP-7805 modifications to optimistic sync for
inclusion list satisfaction. It extends the
[Gloas optimistic sync specification](../../gloas/optimistic-sync.md).

## Mechanisms

### How to optimistically import payloads

#### How to track inclusion list satisfaction

*[New in EIP7805]*

When optimistically importing an envelope:

- The
  [`is_inclusion_list_satisfied`](./fork-choice.md#is_inclusion_list_satisfied)
  function MUST return `True` if the execution engine returns `NOT_VALIDATED`.
  An `INVALIDATED` response MUST return `False`.

When a payload transitions from `NOT_VALIDATED` -> `VALID`, the response from
the execution engine also indicates whether the payload satisfies the inclusion
list constraints. The consensus engine MUST record the result for that payload.
The recorded inclusion list satisfaction of its ancestors remains unchanged.
