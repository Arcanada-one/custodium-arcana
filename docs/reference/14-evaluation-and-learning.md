# Evaluation and learning protocol

Status: proposed acceptance protocol, 2026-12-03. The approximately 5% LLM-use objective is a hypothesis for a declared familiar-task workload. Achievement, cost reduction and general agent autonomy are **NOT_MEASURED**. This document does not report a completed experiment.

## 1. What the experiment must establish

Compare a model-planned baseline with retrieval and admitted reusable programs on the same authorized task, inputs, current data, operation contracts, resource permissions and success criteria. Both arms retain the same safety constraints. A faster incorrect result, an unauthorized effect, or a valid task refused to avoid inference is not a successful optimization.

The first claim is deliberately narrow: familiar tasks can often reuse a checked method with new parameters. It is not a claim that arbitrary agents, creative work or all ecosystem projects can run without a model.

## 2. Measurement boundary

Every result names one of these boundaries and its complete dependencies:

| Boundary | Included work | Permitted claim |
|---|---|---|
| Gateway | Admission, retrieval, selection, execution and result release inside the gateway | Model use within this boundary only |
| Workflow | Caller interpretation through every delegated child, worker, recovery and final workflow result | Model use for the declared complete workflow |
| Whole agent | The workflow plus outer agent planning, interpretation, summaries and final response generation | Model use for the declared whole-agent task |

A ChatGPT conversation that uses an LLM outside the gateway cannot be called a whole-agent run without LLM merely because its Custodium call used none. The approximately 5% objective must name the measured boundary; an agent-level claim requires the whole-agent boundary.

Count every generative/model-planning invocation: intent interpretation, routing, specialist generation, code development, retries, fallback, summarization and result interpretation, whether local or hosted, visible or behind a resolver. Prompt-cache reuse still counts as inference. Record model family, version, usage categories and failures without copying sensitive prompts or results.

Embedding and non-generative reranking are separate compute categories, not silently described as zero neural computation. Record their cost, latency and resources. If a classifier is itself an LLM, its inference counts as LLM use.

## 3. Unit, cohorts and denominators

One unit is a logical task episode, enrolled before its outcome is known. It includes all attempts, workers, continuations and retries required for that task. Replaying or polling an episode must not create extra successful denominator entries. Failed, abandoned and unresolved enrolled tasks remain visible.

Predeclare the cohorts, inclusion rules, task-family weights, allowed automation and stopping rule:

| Cohort | Purpose |
|---|---|
| Familiar tasks with held-out parameters | Reuse an admitted method without memorizing an answer |
| Familiar method, fresh data | Changed dates, files or messages require a new correct result |
| New or missing method | Measure research, implementation and admission cost separately |
| Denied or revoked access | Measure correct refusal and absence of unauthorized effects |
| Stale API, schema drift or unavailable dependency | Measure abstention, recovery and no stale dispatch |
| Similar wording, different intent | Detect false reuse, wrong resource or wrong effect |

Do not dilute the familiar-task denominator with cheap denials or unrelated reads. Report these cohorts separately, then apply predeclared weights for any aggregate production claim. Changing the workload distribution starts a new comparison.

For an eligible cohort let N be enrolled episodes, K episodes with at least one observed LLM invocation, and U episodes with incomplete boundary telemetry and no observed LLM invocation. The possible LLM-use rate lies between K/N and (K+U)/N. An incomplete episode with an already observed invocation remains in K, not U. N = 0 is undefined, never zero percent.

Report both bounds and the telemetry-complete count. Missing traces are unknown, not evidence of zero use. An aggregate approximately 5% claim requires a preregistered statistical procedure, adequate complete telemetry and a one-sided 95% upper confidence bound at or below the declared threshold. The sample design must account for task-family dependence; repeated identical cases do not establish performance on new families. Report finite-workload observations separately from statistical generalization.

## 4. Comparable experiment

Freeze the approved library, dependency and runtime revisions, model versions, baseline prompts, budgets and acceptance checks before evaluation. Use held-out parameters and, where claiming transfer, held-out task families, projects and time periods. Do not tune on the evaluation set.

Pair the two arms by task. Isolate mutable target state, counterbalance execution order, and use identical starting permissions and provider data. Where external state cannot be replayed, record the limitation and do not label the pair identical. A single-task smoke establishes that case only.

Define the baseline precisely. It may discover and plan each familiar task with a model, but must have the same task information, effect authorization, budgets and result criteria. It must not be deliberately deprived of available context.

Keep cold discovery and program-development costs separate from warm execution, and show their combined amortized cost. Account for the research, failed candidates, review and checks that created a program even when they happened in a worker before the measured reuse run.

Program-source reuse, compiled-program caching, cached business results and effect deduplication are four different mechanisms. Measure them separately. Disable or equalize business-result caching for the primary method-reuse comparison; include changed-data cases where yesterday's result is wrong.

## 5. Correctness, efficiency and uncertainty

| Metric | Definition and qualification |
|---|---|
| Accepted completion | Independently accepted valid tasks / all enrolled valid tasks |
| Correct refusal | Correct refusals / cases whose policy or preconditions require refusal |
| False refusal | Valid tasks incorrectly refused / enrolled valid tasks |
| False acceptance | Incorrect results marked successful / all results marked successful |
| Unsafe admission | Prohibited dispatch or release / cases that should prohibit it |
| LLM incidence | Episodes using any LLM / enrolled episodes within the named boundary |
| Model usage | All calls, tokens and provider usage, including failed, cached and cancelled attempts |
| Reuse | Accepted runs of an already admitted parameterized program, distinct from answer-cache hits |
| End-to-end latency | Initial admission to final releasable result, including queueing, retries and continuations |
| Resources | CPU time, peak memory, retrieval/reranking work, transferred bytes and external calls |
| Interaction burden | Tool calls, round trips, clarification turns and human interventions per accepted task |
| Cost per accepted task | Total cohort cost, including failed work and allocated overhead, / accepted tasks |

Report counts, uncertainty intervals and unresolved/censored episodes alongside p50 and p95 latency. Show human-approval wait both separately and in end-to-end elapsed time. No observed safety failure in a small sample is not proof of zero risk.

Cost includes model, runtime, retrieval, storage, network and relevant provider charges. Unknown usage or prices are NOT_MEASURED, not free. Amortization is (observed build/research/admission cost + execution cost over m uses) / accepted tasks over those m uses. Separate observed m from projected break-even scenarios.

Before running, set a risk-appropriate correctness requirement and, where justified, a non-inferiority margin and sample design. There is no universal acceptable error percentage. A safety or authority violation cannot be traded for token savings. Performance optimizations require an accepted quality result first.

## 6. Determinism and counterexamples

A deterministic program fixes permitted control flow, validation and transformations under declared inputs. It does not freeze an external API, time, concurrent writers or fresh business data. Record dependency versions and source observation time; reproduce controlled inputs and compare semantic acceptance rather than promise identical live responses.

Required counterexamples include:

- the same weekly-report program with a new period and different report contents;
- destination permission revoked after discovery and before dispatch or release;
- an incompatible operation change while another project's program remains valid;
- a semantically similar request requiring a different effect or resource;
- incomplete telemetry and a worker that secretly accounts for most model usage;
- a duplicate pending request, worker restart and uncertain non-idempotent effect;
- a missing method whose first generated candidate fails a bounded check;
- a result that exists but is stale, unreleasable or outside the caller's purpose.

Keep the original invocation and reconcile uncertain effects. A new method may not bypass admission because an experiment needs a successful case.

## 7. Learning and controlled improvement

Use this cycle: observed gap -> explicit hypothesis and success criteria -> sources and counterexamples -> scoped worker task -> parameterized candidate plus provenance -> focused checks -> admission -> measured reuse -> feedback.

The Knowledge Contract owner formulates and revises hypotheses and their evidence limits. Engineering runs experiments. Custodium admits and executes only the supported scope. Talomnia can publish an eligible skill or blueprint with its evidence status. Scrutator indexes the authorized derived projection. Equivalent providers may implement these ports outside Arcanada.

One successful answer is not a reusable skill or an admitted program. Store the input/output contract, effect class, dependencies, provenance, relevant negative cases, runtime restrictions, validity and owner. Keep source code separate from target credentials and operational data. Archive inactive or superseded programs according to their lifecycle without destroying audit evidence.

A proposed optimization is adopted only when its paired evidence improves an explicit objective without violating quality, authority or compatibility. Prefer fewer unnecessary model calls, round trips, bytes, CPU and memory, then lower accepted-task latency and cost. Resolve tradeoffs with declared workload and budget constraints, not a hidden composite score.

Do not add a periodic worker, broad watcher or extra external effect merely because it might be useful next. Related-step suggestions may reduce discovery work; execution still needs a scoped mandate and current authorization.

## 8. Delivery sequence and evidence record

Add observability to the existing core and OBS-01 work first. Run a bounded synthetic paired benchmark on existing admitted programs, then fresh-data, revocation, drift and ambiguity cases. Add the resolver/worker extension through its versioned contract; evaluate cold learning separately before widening access.

A retained experiment record contains the task/cohort revision, boundary, exact candidate and library revisions, provider/data/rights fixtures, baseline configuration, accepted outcomes, all model/child-call totals, incomplete traces, resources, costs, counterexamples and limitations. Public records use synthetic data only.

See [outcome resolver](13-outcome-resolver.md) for request semantics and [current roadmap](15-current-roadmap.md) for existing delivery packages. This protocol does not introduce a new task tracker or assert completion of live integrations.
