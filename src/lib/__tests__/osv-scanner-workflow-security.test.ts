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
    const reporters = steps.filter((step) =>
      new RegExp(`uses:\\s+google/osv-scanner-action/osv-reporter-action@${OSV_SHA}`).test(step),
    )
    expect(reporters).toHaveLength(1)
    expect(reporters[0]).toContain('--old=old-results.json')
    expect(reporters[0]).toContain('--new=new-results.json')
    expect(reporters[0]).toContain('--fail-on-vuln=true')
    expect(reporters[0]).not.toContain('continue-on-error')
    expect(source).not.toContain('--fail-on-vuln=false')

    // SARIF goes to code-scanning through the pinned upload-sarif action.
    const upload = steps.find((step) =>
      /uses:\s+github\/codeql-action\/upload-sarif@[0-9a-f]{40}\b/.test(step),
    )
    expect(upload).toBeDefined()
    expect(upload).toContain('sarif_file: results.sarif')
  })
})
