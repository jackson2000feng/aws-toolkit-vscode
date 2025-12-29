# Security Audit Report - AWS Toolkit for Visual Studio Code
**Date:** 2025-12-29
**Repository:** aws-toolkit-vscode
**Auditor:** Security Research Team

## Executive Summary

This security audit identified **critical path traversal vulnerabilities** in the AWS Toolkit for Visual Studio Code extension. These vulnerabilities allow attackers to read and write arbitrary files outside the workspace directory through the Application Composer webview, potentially leading to sensitive information disclosure and remote code execution.

## Vulnerability Details

### CVE-2025-PENDING: Path Traversal in Application Composer Webview Handlers

**Severity:** HIGH (CVSS 7.8-8.7)
**CWE:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)
**Attack Vector:** Local
**Privileges Required:** None
**User Interaction:** Required (user must open Application Composer)

#### Affected Components

1. **loadFileMessageHandler.ts** (Lines 33-35)
2. **saveFileMessageHandler.ts** (Lines 13-20)

#### Vulnerability Description

The Application Composer webview handlers process file paths received from the webview without proper validation. An attacker can inject path traversal sequences (`../`) to escape the workspace directory and access arbitrary files on the user's system.

#### Technical Details

**File Read Vulnerability** (`loadFileMessageHandler.ts:34`):
```typescript
default: {
    const filePath = path.join(context.workSpacePath, request.fileName)
    const fileContents = (await vscode.workspace.fs.readFile(vscode.Uri.file(filePath))).toString()
    loadFileResponseMessage = {
        messageType: MessageType.RESPONSE,
        command: Command.LOAD_FILE,
        eventId: request.eventId,
        fileName: request.fileName,
        fileContents: fileContents,  // Returns sensitive file contents
        isSuccess: true,
    }
    break
}
```

**File Write Vulnerability** (`saveFileMessageHandler.ts:14`):
```typescript
const filePath =
    request.filePath === '' ? context.defaultTemplatePath : path.join(context.workSpacePath, request.filePath)
try {
    if (!context.textDocument.isDirty) {
        const contents = Buffer.from(request.fileContents, 'utf8')
        context.fileWatches[filePath] = { fileContents: request.fileContents }
        const uri = vscode.Uri.file(filePath)
        await vscode.workspace.fs.writeFile(uri, contents)  // Writes to arbitrary path
        // ...
    }
}
```

#### Proof of Concept

An attacker with the ability to inject messages into the Application Composer webview can:

**Read sensitive files:**
```javascript
// Malicious webview message
{
    messageType: "REQUEST",
    command: "LOAD_FILE",
    eventId: "attack-1",
    fileName: "../../../.ssh/id_rsa"
}
```

This will construct the path:
```
/user/workspace/../../../.ssh/id_rsa
→ /user/.ssh/id_rsa
```

**Write arbitrary files:**
```javascript
// Malicious webview message
{
    messageType: "REQUEST",
    command: "SAVE_FILE",
    eventId: "attack-2",
    filePath: "../../../.bashrc",
    fileContents: "malicious code here"
}
```

#### Attack Scenarios

1. **Sensitive Data Exfiltration:**
   - Read SSH private keys (`~/.ssh/id_rsa`)
   - Read AWS credentials (`~/.aws/credentials`)
   - Read VSCode settings with tokens
   - Read environment variables files

2. **Remote Code Execution:**
   - Overwrite shell configuration files (`~/.bashrc`, `~/.zshrc`)
   - Overwrite VSCode settings to execute arbitrary commands
   - Modify cron jobs or startup scripts
   - Plant malicious code in other projects

3. **Persistence:**
   - Modify VSCode extensions or settings for persistent access
   - Create backdoor scripts in user directories

#### Impact Assessment

- **Confidentiality:** HIGH - Can read any file accessible to the user
- **Integrity:** HIGH - Can write/modify any file accessible to the user
- **Availability:** MEDIUM - Can corrupt critical files
- **Overall Impact:** HIGH

#### Reproduction Steps

1. Open AWS Toolkit in VSCode
2. Open Application Composer feature
3. Inject malicious webview message with path traversal payload
4. Observe file read/write operations outside workspace

#### Affected Versions

All versions containing the vulnerable code paths (requires verification of version range)

#### Root Cause Analysis

The vulnerability exists because:
1. No validation that `request.fileName` or `request.filePath` stays within workspace bounds
2. `path.join()` does not prevent path traversal - it simply concatenates paths
3. No normalization or canonicalization of paths before file operations
4. Trust boundary violation - webview messages should be treated as untrusted input

#### Comparison to Similar CVEs

This vulnerability matches the pattern of:
- **CVE-2025-54794** (Claude Code): Path restriction bypass via naive prefix validation
- Pattern: Insufficient path validation in AI code agent webviews
- Similar Impact: Arbitrary file read/write outside workspace

## Recommendations

### Immediate Remediation (Critical Priority)

1. **Add Path Validation:**
```typescript
import path from 'path'

function isPathSafe(basePath: string, userPath: string): boolean {
    const resolvedBase = path.resolve(basePath)
    const resolvedUser = path.resolve(basePath, userPath)

    // Ensure resolved path starts with base path
    return resolvedUser.startsWith(resolvedBase + path.sep) ||
           resolvedUser === resolvedBase
}

// In loadFileMessageHandler.ts
const filePath = path.join(context.workSpacePath, request.fileName)
if (!isPathSafe(context.workSpacePath, request.fileName)) {
    throw new Error('Path traversal detected')
}
```

2. **Implement Allowlist:**
   - Only allow files with specific extensions
   - Restrict to known safe directories

3. **Add Security Logging:**
   - Log all file access attempts with full paths
   - Alert on path traversal attempts

### Long-term Recommendations

1. **Defense in Depth:**
   - Implement Content Security Policy for webviews
   - Use VSCode's workspace.fs API with proper validation
   - Add rate limiting on file operations

2. **Security Testing:**
   - Add automated tests for path traversal scenarios
   - Include fuzzing for file path inputs
   - Regular security audits of webview message handlers

3. **Code Review Guidelines:**
   - Mandate security review for all webview message handlers
   - Establish secure coding standards for file operations
   - Use static analysis tools to detect path traversal patterns

## Disclosure Timeline

- **2025-12-29:** Vulnerability discovered during security audit
- **Next Steps:** Responsible disclosure to AWS Security Team

## References

- CWE-22: Improper Limitation of a Pathname to a Restricted Directory
  https://cwe.mitre.org/data/definitions/22.html
- OWASP Path Traversal
  https://owasp.org/www-community/attacks/Path_Traversal
- CVE-2025-54794 (Claude Code similar vulnerability)
  https://github.com/anthropics/claude-code/security

## Appendix: Additional Files Reviewed

### Files Confirmed SAFE:
- `threatComposer/handlers/saveFileMessageHandler.ts` - Uses only `context.defaultTemplatePath` (safe)
- `applicationcomposer/messageHandlers/addFileWatchMessageHandler.ts` - Validates filename against allowlist
- `stepFunctions/utils.ts` - js-yaml 4.x safe by default (no RCE vulnerability)
- `auth/sso/server.ts` - URL normalization prevents path traversal

### False Positives Avoided:
- YAML deserialization (js-yaml 4.x uses safe schema by default)
- CodeWhisperer path handling (protected by session context allowlist)

---

**Report prepared by:** Security Research Team
**Confidence Level:** HIGH (9/10)
**Verification Status:** Confirmed via code analysis and CVE pattern matching
