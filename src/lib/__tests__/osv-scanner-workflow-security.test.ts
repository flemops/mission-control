import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const OSV_SHA = '8dc09193bb540e09b23da07ad7e30bd33bf87018'
const FULL_SHA = /^[0-9a-f]{40}$/

function loadWorkflow(): string {
  return readFileSync(join(process.cwd(), '.github/workflows/osv-scanner.yml'), 'utf8')
}

// Steps of the single job, each as raw text (steps start with "      - ").
function jobSteps(source: string): string[] {
  const afterSteps = source.split(/^    steps:\s*$/m)[1] ?? ''
  return afterSteps.split(/^      - /m).slice(1)
}

describe('OSV-Scanner workflow security contract', () => {
  it('scans and compares the pnpm lockfile with pinned direct steps, without job outputs', () => {
    const source = loadWorkflow()

    // Triggers: pull_request / merge_group on main, never push.
    expect(source).toMatch(/pull_request:\s*\n\s+branches: \[main\]/)
    expect(source).toMatch(/merge_group:\s*\n\s+branches: \[main\]/)
    expect(source).not.toContain('push:')

    // Permissions: read-only at workflow level; security-events: write only on the job.
    const [workflowLevel, jobLevel] = source.split(/^jobs:\s*$/m)
    expect(workflowLevel).toContain('contents: read')
    expect(workflowLevel).not.toContain('security-events')
    expect(workflowLevel).not.toContain('write')
    expect(jobLevel).toContain('security-events: write')
    expect(source.match(/security-events: write/g)).toHaveLength(1)
    expect(source).not.toContain('contents: write')
    expect(source).not.toContain('pull-requests: write')

    // No job outputs: the base-branch scan can exceed GitHub's 1 MiB job-output limit.
    expect(source).not.toMatch(/^\s*outputs:/m)

    // Every action is pinned to a full commit SHA.
    const actionRefs = [...source.matchAll(/uses:\s+\S+@(\S+)/g)].map((match) => match[1])
    expect(actionRefs.length).toBeGreaterThan(0)
    for (const ref of actionRefs) expect(ref).toMatch(FULL_SHA)

    const steps = jobSteps(source)

    // Checkout does not persist credentials.
    const checkout = steps.find((step) => /uses:\s+actions\/checkout@/.test(step))
    expect(checkout).toBeDefined()
    expect(checkout).toContain('persist-credentials: false')

    // Two scans (base, then PR) on the lockfile, both on the pinned scanner action.
    const scans = steps.filter((step) =>
      new RegExp(`uses:\\s+google/osv-scanner-action/osv-scanner-action@${OSV_SHA}`).test(step),
    )
    expect(scans).toHaveLength(2)
    for (const scan of scans) expect(scan).toContain('--lockfile=./pnpm-lock.yaml')
    expect(scans[0]).toContain('--output=old-results.json')
    expect(scans[1]).toContain('--output=new-results.json')

    // The reporter compares old vs new, fails on any new vulnerability, and cannot be skipped over.
    const reporters = steps.filter((step) => step.startsWith('name: "Run osv-scanner-reporter"'))
    expect(reporters).toHaveLength(1)
    expect(reporters[0]).toContain('--old=old-results.json')
    expect(reporters[0]).toContain('--new=new-results.json')
    expect(reporters[0]).toContain('--fail-on-vuln=true')
    expect(reporters[0]).not.toContain('continue-on-error')
    // Reporter image pinned by digest, run in a shell step that keeps its exit code (pipefail)
    // and fails when the reporter swaps an undecodable report for an empty one.
    expect(reporters[0]).toMatch(/OSV_IMAGE: ghcr\.io\/google\/osv-scanner-action@sha256:[0-9a-f]{64}/)
    expect(reporters[0]).toContain('--entrypoint /root/osv-reporter "$OSV_IMAGE"')
    expect(reporters[0]).toContain('set -o pipefail')
    expect(reporters[0]).toContain('| tee "$log"')
    // Log lives in a fresh temp file under RUNNER_TEMP (not a path inside the PR checkout);
    // grep exit 0 = undecodable report, 2 = unreadable log, both fail the step; 1 = no match.
    expect(reporters[0]).toContain('log="$(mktemp "$RUNNER_TEMP/osv-reporter.XXXXXX")"')
    expect(reporters[0]).not.toContain('reporter.log')
    expect(reporters[0]).toContain("grep -q 'failed to open new results' \"$log\" || rc=$?")
    expect(reporters[0]).toContain('"$rc" -eq 0')
    expect(reporters[0]).toContain('"$rc" -eq 2')
    expect(reporters[0]).toContain('exit 1')
    expect(reporters[0]).not.toContain('osv-reporter-action')
    expect(source).not.toContain('--fail-on-vuln=false')

    // Step order: checkout -> base resolution -> base scan -> PR scan -> report validation -> reporter.
    const index = (needle: RegExp) => steps.findIndex((step) => needle.test(step))
    const order = [
      index(/uses:\s+actions\/checkout@/),
      index(/name: "Resolve base commit"/),
      index(/name: "Checkout target branch"/),
      steps.indexOf(scans[0]),
      index(/name: "Checkout current branch"/),
      steps.indexOf(scans[1]),
      index(/name: "Validate scan reports"/),
      steps.indexOf(reporters[0]),
    ]
    expect(order.every((position) => position >= 0)).toBe(true)
    expect([...order].sort((a, b) => a - b)).toEqual(order)

    // Base commit comes from the event payload (pull_request and merge_group), validated as a SHA.
    const resolve = steps[order[1]]
    expect(resolve).toContain('github.event.pull_request.base.sha')
    expect(resolve).toContain('github.event.merge_group.base_sha')
    expect(resolve).toContain('[[ ! "$BASE_SHA" =~ ^[0-9a-f]{40}$ ]]')
    // Event expressions live in env:, never interpolated into run:.
    const runAt = resolve.indexOf('run: |')
    const [resolveEnv, resolveRun] = [resolve.slice(0, runAt), resolve.slice(runAt)]
    expect(resolveEnv).toContain('github.event.pull_request.base.sha')
    expect(resolveRun).not.toContain('${{')
    expect(resolveRun).toContain('$GITHUB_EVENT_NAME')
    expect(resolve).toContain('exit 1')
    expect(steps[order[2]]).toContain('git checkout --detach "$BASE_SHA"')
    expect(source).not.toContain('GITHUB_BASE_REF')

    // Both reports must exist and be valid JSON before the reporter runs.
    const validate = steps[order[6]]
    expect(validate).toContain('old-results.json')
    expect(validate).toContain('new-results.json')
    // Shape check on the first and only JSON document (the reporter reads only the first):
    // slurp (-s) + length==1, object with a results array whose items hold a packages array.
    const filter = /jq (-s -e) '([^']+)'/.exec(validate)
    expect(filter?.[1]).toBe('-s -e')
    expect(filter?.[2]).toBe(
      'length==1 and (.[0]|type=="object" and (.results|type=="array") and all(.results[]; type=="object" and (.packages|type=="array")))',
    )
    expect(validate).toContain('exit 1')
    expect(validate).not.toMatch(/^\s+if:/m)
    expect(reporters[0]).not.toMatch(/^\s+if:/m)

    // SARIF goes to code-scanning through the pinned upload-sarif action.
    const upload = steps.find((step) =>
      /uses:\s+github\/codeql-action\/upload-sarif@[0-9a-f]{40}\b/.test(step),
    )
    expect(upload).toBeDefined()
    expect(upload).toContain('sarif_file: results.sarif')
  })
})
