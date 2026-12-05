import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

describe('OSV-Scanner workflow security contract', () => {
  it('compares the pnpm lockfile on pull requests with pinned action steps and no job outputs', () => {
    const source = readFileSync(
      join(process.cwd(), '.github/workflows/osv-scanner.yml'),
      'utf8',
    )

    expect(source).toContain('pull_request:')
    expect(source).toContain('merge_group:')
    expect(source).not.toContain('push:')
    expect(source).toContain('actions: read')
    expect(source).toContain('contents: read')
    expect(source).toContain('security-events: write')
    expect(source).not.toContain('contents: write')
    expect(source).not.toContain('pull-requests: write')
    expect(source).toContain('persist-credentials: false')
    expect(source).toContain('--lockfile=./pnpm-lock.yaml')
    expect(source).toContain('--old=old-results.json')
    expect(source).toContain('--new=new-results.json')
    expect(source).toContain('--fail-on-vuln=true')
    expect(source).not.toContain('--fail-on-vuln=false')

    // Job outputs would carry the base-branch scan and can exceed GitHub's 1 MiB limit.
    expect(source).not.toMatch(/^\s*outputs:/m)

    // Every action is pinned to a full commit SHA.
    const actionRefs = [...source.matchAll(/uses:\s+\S+@(\S+)/g)].map((match) => match[1])
    expect(actionRefs.length).toBeGreaterThan(0)
    for (const ref of actionRefs) expect(ref).toMatch(/^[0-9a-f]{40}$/)

    // Scanner and reporter stay on the SHA of the Google reusable workflow release.
    const osvRefs = [...source.matchAll(/uses:\s+google\/osv-scanner-action\/\S+@(\S+)/g)].map(
      (match) => match[1],
    )
    expect(osvRefs).toEqual([
      '8dc09193bb540e09b23da07ad7e30bd33bf87018',
      '8dc09193bb540e09b23da07ad7e30bd33bf87018',
      '8dc09193bb540e09b23da07ad7e30bd33bf87018',
    ])
  })
})
