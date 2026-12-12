# Altair -- Fork Choice

<!-- mdformat-toc start --slug=github --no-anchors --maxlevel=6 --minlevel=2 -->

- [Introduction](#introduction)
- [Helpers](#helpers)
  - [`get_sync_message_due_ms`](#get_sync_message_due_ms)
  - [`get_contribution_due_ms`](#get_contribution_due_ms)

<!-- mdformat-toc end -->

## Introduction

This is the modification of the fork choice according to the Altair upgrade.

Unless stated explicitly, all prior functionality from
[Phase0](../phase0/fork-choice.md) is inherited.

## Helpers

### `get_sync_message_due_ms`

*[New in Altair]*

```python
def get_sync_message_due_ms() -> Uint64:
    return get_slot_component_duration_ms(SYNC_MESSAGE_DUE_BPS)
```

### `get_contribution_due_ms`

*[New in Altair]*

```python
def get_contribution_due_ms() -> Uint64:
    return get_slot_component_duration_ms(CONTRIBUTION_DUE_BPS)
```
