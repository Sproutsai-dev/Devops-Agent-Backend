# 100 test scenarios

Run them on purpose (they are skipped in a normal test run):

```
RUN_SCENARIOS=1 .venv/bin/python -m pytest -q tests/test_scenarios_100.py
```

Data: `tests/scenarios_100.json`. Runner: `tests/test_scenarios_100.py`. All scenarios use in-memory storage and fake connectors.

| ID | Area | Scenario |
|---|---|---|
| S001 | intent | Prod deploy is a clear deploy |
| S002 | intent | Grafana error logs are a log read |
| S003 | intent | Plain question has no tool words |
| S004 | intent | Negated deploy stays a log read |
| S005 | intent | Read plus write asks first |
| S006 | intent | Logs and metrics together are one compound read |
| S007 | intent | How-to question about deploys is not a deploy |
| S008 | intent | Restart with a named target is a container action |
| S009 | intent | Fix the last failure is remediation |
| S010 | intent | SSH and disk check is an SSH question |
| S011 | intent | Failed build number is a Jenkins read |
| S012 | intent | Explain the attached report is a plain answer |
| S013 | intent | Patch release is a release workflow |
| S014 | intent | Sub-agent request goes to the edge agent |
| S015 | intent | Clearing a cache is a general operation |
| S016 | intent | Killing a stuck process is a general operation |
| S017 | intent | Truncating a table is a general operation |
| S018 | intent | A bare change verb asks before acting |
| S019 | intent | A question about a failed delete is not a change |
| S020 | intent | Container workflow beats the general operation |
| S021 | decision | Admin staging deploy is planned at 100 and waits for approval like the gate |
| S022 | decision | Member staging deploy waits for an admin |
| S023 | decision | Prod deploy without a tag asks for the tag |
| S024 | decision | Prod deploy with a tag in ACR is exact |
| S025 | decision | Error logs use the registry Loki labels |
| S026 | decision | Service without Loki labels replies instead of guessing |
| S027 | decision | Mixed question offers an intent choice with a plain answer option |
| S028 | decision | Plain question is delegated read-only |
| S029 | decision | Fix with nothing failed replies |
| S030 | decision | Cache clear is delegated as an operation with writes |
| S031 | decision | Operation names its server |
| S032 | decision | SSH question is delegated to the named server |
| S033 | decision | Cost question reads cost for the month named |
| S034 | decision | Azure question without a group reads the subscription |
| S035 | decision | Failed build question reads the console, never builds |
| S036 | decision | Compound read plans every read |
| S037 | decision | Sub-agent question stays read-only |
| S038 | decision | Explain request is delegated with no tools |
| S039 | decision | Grafana down gives a reply, not a guess |
| S040 | decision | Same client turn returns the same decision |
| S041 | choices | Answering the tag choice gives a plan |
| S042 | choices | A choice is answered only once |
| S043 | choices | A member cannot answer someone else's choice |
| S044 | choices | A cancelled choice cannot be answered |
| S045 | choices | A follow-up deploy uses the bound job |
| S046 | choices | Follow-up logs use the bound service |
| S047 | choices | Answering a choice is remembered |
| S048 | choices | Memory breaks a near tie |
| S049 | choices | Memory never makes a weak match certain |
| S050 | choices | Memory ignores unrelated words |
| S051 | plans | Read-only question refuses a deploy step |
| S052 | plans | Operation accepts a tiered write and marks it for approval |
| S053 | plans | Operation refuses chained commands |
| S054 | plans | SSH plan cannot switch to another server |
| S055 | plans | Admin operation waits for approval like the gate |
| S056 | plans | Two reads joined by && stay a read |
| S057 | plans | xargs into docker inspect is a read |
| S058 | plans | xargs into a removal is refused |
| S059 | plans | A delete joined to a read takes the delete tier |
| S060 | plans | find -delete is a delete |
| S061 | plans | Loops are refused |
| S062 | plans | Piping into a shell is refused |
| S063 | gates | Admin run is approved and its steps authorized |
| S064 | gates | A changed job is refused at authorize |
| S065 | gates | A wrong plan hash is refused |
| S066 | gates | Member run waits, then runs after an admin approves |
| S067 | gates | A member cannot approve |
| S068 | gates | A rejected run never authorizes writes |
| S069 | gates | Kill switch blocks writes |
| S070 | gates | Kill switch does not block reads |
| S071 | gates | An unregistered run fails closed |
| S072 | gates | A choice decision cannot be registered |
| S073 | gates | Approval tokens are hashed and single use |
| S074 | gates | Approval mail is HTML, has one-time links and goes through the outbox |
| S075 | followup | A follow-up read is added and authorized with the new hash |
| S076 | followup | A follow-up deploy is refused |
| S077 | followup | A follow-up shell write is refused |
| S078 | followup | Follow-up rounds stop after three |
| S079 | followup | A closed run takes no follow-up |
| S080 | followup | A follow-up read is a read even for a member |
| S081 | fix | Admin fix still waits for an admin's approval, then runs and is verified |
| S082 | fix | Member fix below 90% is reviewed first, then waits for an admin, then runs |
| S083 | fix | Fix stops when the same error repeats twice |
| S084 | fix | Fix refuses blocked commands |
| S085 | fix | Member fix rejected by an admin never runs the write |
| S086 | api | Internal routes refuse a call without the console token |
| S087 | api | Internal routes accept the console token |
| S088 | api | A wrong console token is refused |
| S089 | api | Webhooks are refused when no webhook token is set |
| S090 | api | A webhook with the wrong token is refused |
| S091 | api | A webhook with the right token is accepted |
| S092 | api | Decide and choose work over the API |
| S093 | api | A stale context write is refused |
| S094 | api | Unknown decision is a 404 |
| S095 | api | Extending an unknown run is a 404 |
| S096 | resilience | Clear question skips the model call |
| S097 | resilience | A question pointing back asks the model |
| S098 | resilience | A slow model is abandoned within the timeout |
| S099 | resilience | A short outage serves the last good list |
| S100 | resilience | Outbox retries five times, then marks the mail failed |
