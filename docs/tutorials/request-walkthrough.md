# Walk through a synthetic request

This tutorial illustrates the proposed contract. It is not a command to run against a deployed endpoint. All identifiers and data are fictional.

An agent asks: "List the titles of my open tasks in the test project."

## Discover

The gateway authenticates the caller through its configured identity provider. It fixes the tenant from verified context and validates the intended test environment. Scrutator searches only metadata that this caller may discover.

Assume it finds the approved `demo.open-task-titles` program. The gateway verifies its complete dependency closure and current permissions. The discovery response has `status: program_match`; it does not execute the program or grant permission by itself.

## Reuse

The caller supplies `state: open` and requests reuse. The sandbox runs the [synthetic program](../../specifications/examples/list-task-titles.js). Its only effect is a call through `capabilities.invoke`. The host supplies the pinned operation contract, validates arguments and checks current resource access. A trusted adapter resolves any required credential without exposing it to the program.

Only permitted task IDs and titles are returned. The host records the actual outcome and applies current response-release policy. There was no classifier call and no new code-generation call.

## API change

The operation owner publishes a new incompatible contract and advances the authoritative epoch. The old program becomes ineligible immediately at admission/dispatch. An outbox notification updates caches and Scrutator. Even if that notification is delayed, the authoritative fence rejects the old program. A program that depends exclusively on another project remains reusable.

## No matching program

If the operation is available but no approved program fits, discovery returns `method_only` and the relevant contract. The calling agent writes new code once. The gateway validates and executes it under the same restrictions. Successful execution alone does not automatically promote it to a shared reusable program.

## Ambiguity or refusal

If the request could mean either reading tasks or closing them, discovery preserves the ambiguity. A separately admitted optional classifier may rank the allowed candidates, or the caller clarifies. A high score cannot authorize closing a task. A denied production request must not be silently substituted with an allowed test action.
