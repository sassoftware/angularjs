# CVE-2026-11998: Analysis and Remediation of an AngularJS SCE Resource URL Policy Bypass through RegExp Matchers with Alternation


| | |
|---|---|
| **Branch** | `1.8.3-CVE-2026-11998` (created from tag `v1.8.3`, commit `cf16b241e`) |
| **Author** | Jinwoo Hwang (https://JinwooHwang.com) |

This branch (`1.8.3-CVE-2026-11998`) contains a security remediation of a resource URL
trust policy bypass in the AngularJS 1.8.3 release. It affects applications that configure
a regular expression containing top-level alternation in
`$sceDelegateProvider.trustedResourceUrlList`.

The CVE details in this report were retrieved on 2026-12-15 from the CVE record
(`https://cveawg.mitre.org/api/cve/CVE-2026-11998`), the NVD record, and the third-party
advisory page that the CVE record references. §3.7 records how the analysis in this
report corresponds to the published advisory.


**Official NVD Description**

> A flaw in AngularJS' Strict Contextual Escaping (SCE) logic allows bypassing certain SCE
> policies for resource URLs and can lead to arbitrary JavaScript execution within the
> context of the victim's browser session.
>
> SCE's purpose is to ensure that only trusted or safe values are used in certain
> security-sensitive contexts, such as resource URLs, including URLs that define executable
> JavaScript scripts, '&lt;iframe&gt;' documents, route templates, etc. A flaw in the logic
> that tries to match entire URLs against regular expression matchers can result in partial
> matches for certain types of regular expressions, effectively bypassing the policies and
> allowing the use of unsafe values as resource URLs.
>
> This issue affects AngularJS versions greater than or equal to 1.2.0-rc.3.
>
> Note: The AngularJS project was already End-of-Life when this CVE was published and will
> not receive any updates to address this issue. For more information see the End-of-Life
> announcement https://docs.angularjs.org/misc/version-support-status .

---

## 1. Vulnerability Overview

| Field | Value |
|---|---|
| **CVE** | CVE-2026-11998, *AngularJS XSS via SCE resource URL sanitization bypass* |
| **CVE record** | State `PUBLISHED`. Reserved 2026-06-11, published 2026-06-24, last updated 2026-08-05. Tags: `x_open-source`, `unsupported-when-assigned`. NVD status: `Awaiting Analysis` (last modified 2026-10-25). |
| **CWE ID** | CWE-791, Incomplete filtering of special elements (assigned by the CNA) |
| **CAPEC** | CAPEC-63, Cross-Site Scripting (XSS) (from the CVE record) |
| **CVSS v4.0** | Not present in the CVE record or the NVD record |
| **CVSS v3.1** | **7.6 HIGH**, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:L` (CNA score). NVD has not published its own score. |
| **CISA SSVC** | Exploitation: `poc`. Automatable: `no`. Technical Impact: `partial`. (CISA ADP, 2026-06-25) |
| **Affected versions** | **Per the CVE record:** package `angular`, `>=1.2.0-rc.3`. **Confirmed here by test:** 1.8.3 (tag `v1.8.3`, commit `cf16b241e`). **Confirmed here by source inspection, not tested:** of the 209 tags in the repository, 152 contain the defective line unchanged, namely `v1.2.0-rc.3` and every later tag through `v1.8.3`. The other 57 tags do not contain it and are all earlier; the latest of them is `v1.2.0-rc.2`. This agrees with the range in the CVE record. On `master` the line was introduced by commit `93ce5923e` (authored 2013-09-24, committed 2013-10-01). |
| **Fixed upstream in** | None. The CVE record states that AngularJS "will not receive any updates to address this issue". `refs/heads/master` of `github.com/angular/angular.js`, queried with `git ls-remote` on 2026-12-15, is at `d8f77817e` (commit dated 2024-04-12), and `src/ng/sce.js` at that commit still contains the unfixed line. |
| **Reference** | `https://cveawg.mitre.org/api/cve/CVE-2026-11998` |

---

## 2. Executive Summary

AngularJS decides which web addresses an application may load code-like content from:
page templates, scripts fetched through JSONP, and addresses placed in frames, forms and
stylesheet links. By default only the application's own site is allowed. An application
that needs more can register a list of trusted addresses, and one way to write an entry in
that list is as a *regular expression*, a compact pattern that describes a family of
addresses.

AngularJS documents that such a pattern is always compared against the **entire** address,
so that `good.com/app` cannot be satisfied by a longer address that merely contains it. To
do this it adds a "must start here" marker to the front of the pattern and a "must end
here" marker to the back.

Patterns can contain an "either this or that" choice. In the affected version the two
markers are attached to the pattern as plain text, and because of how such choices are
read, the start marker ends up applying only to the first choice and the end marker only to
the last. Each choice is then checked against only one end of the address instead of both.

The practical consequence is that an address the application never intended to trust can
pass the check, as long as it begins like the first choice or ends like the last one. In
the test made for this report, an address on a different site passed because a trusted
address had been appended to it after a `#`.

**Risk profile.** What raises the risk: the check guards the loading of templates, of
JSONP responses, and of addresses bound into frames, forms and links. The AngularJS source
describes JSONP as "allowing a script to have full access to our DOM and JS space"
(`src/ng/http.js`, lines 1380-1381), and gives that as the reason the address must pass
this check. What lowers it: the default configuration is not affected. The application must
have registered a regular expression that contains a top-level choice in its trusted list;
entries written as plain strings with wildcards, which the documentation recommends, are
not affected, and neither are patterns where the choice sits inside parentheses.

The published CVE record rates the issue 7.6 (High) and describes the outcome as arbitrary
JavaScript execution in the victim's browser session. 

Two things were **not** established for this report. No application was examined, so
nothing is claimed about whether an outside party can supply an address that reaches the
check. And no load of content from an unintended site was carried out; the
evidence stops at the check accepting the address.

A second consequence is worth noting for release planning: the same code prepares the
*banned* list. There, the defect makes an affected pattern block **more** addresses than
written, so correcting it makes such a pattern block fewer. Sites that use a choice pattern
in the banned list must review it before taking the fix (see §3.6 and the warning in
§5.3).

---

## 3. Root Cause Analysis

### 3.1 The defect

`src/ng/sce.js`, `adjustMatcher(matcher)`, lines 51-76 on the unfixed baseline (`v1.8.3`):

```js
function adjustMatcher(matcher) {
  if (matcher === 'self') {
    return matcher;
  } else if (isString(matcher)) {
    // Strings match exactly except for 2 wildcards - '*' and '**'.
    // '*' matches any character except those from the set ':/.?&'.
    // '**' matches any character (like .* in a RegExp).
    // More than 2 *'s raises an error as it's ill defined.
    if (matcher.indexOf('***') > -1) {
      throw $sceMinErr('iwcard',
          'Illegal sequence *** in string matcher.  String: {0}', matcher);
    }
    matcher = escapeForRegexp(matcher).
                  replace(/\\\*\\\*/g, '.*').
                  replace(/\\\*/g, '[^:/.?&;]*');
    return new RegExp('^' + matcher + '$');
  } else if (isRegExp(matcher)) {
    // The only other type of matcher allowed is a Regexp.
    // Match entire URL / disallow partial matches.
    // Flags are reset (i.e. no global, ignoreCase or multiline)
    return new RegExp('^' + matcher.source + '$');       // <-- anchors concatenated as text
  } else {
    throw $sceMinErr('imatcher',
        'Matchers may only be "self", string patterns or RegExp objects');
  }
}
```

Every entry an application supplies for the trusted and banned lists passes through this
function once, at configuration time (`adjustMatchers`, line 79, called from the `trustedResourceUrlList`
setter at line 214 and the `bannedResourceUrlList` setter at line 266). For a `RegExp`
entry, the function builds a new expression by concatenating `^`, the original source text,
and `$`. **The source is not grouped first.**

### 3.2 The invariant that was assumed but never enforced

The comment in the `isRegExp` arm of the function states the intent: "Match entire URL /
disallow partial matches."
The public documentation in the same file makes the same promise to application authors
(lines 714-717):

> The regular expression must be an instance of RegExp (i.e. not a string.)  It is
> matched against the **entire** *normalized / absolute URL* of the resource being tested
> (even when the RegExp did not have the `^` and `$` codes.)

That is only true if `^` and `$` apply to the whole expression. They do not when the source
contains top-level alternation (`|`). Given a source of the form `A|B`, the concatenation
produces `^A|B$`, and the observed behavior (§3.4, §4.3) is that of `(^A)|(B$)`:

- the first alternative is anchored at the start only, so it accepts any URL that *begins
  with* a match for `A`;
- the last alternative is anchored at the end only, so it accepts any URL that *ends with*
  a match for `B`;
- with three alternatives, the middle one carries no anchor at all. Observed on the
  baseline with `/http:\/\/a\.test\/x|http:\/\/b\.test\/y|http:\/\/c\.test\/z/`:
  `http://n.test/http://b.test/y/more` is trusted, although the middle alternative matches
  neither its start nor its end.

The invariant, *"an adjusted matcher accepts a URL only if the whole URL matches"*, is
assumed by the matching code (`matchUrl`, line 302, uses an unanchored `exec`) and by every
application that relies on the documentation. String concatenation does not enforce it.

### 3.3 Execution flow, entry point to defect

```
  application configuration
  $sceDelegateProvider.trustedResourceUrlList([ ..., /A|B/ ])            [line 212]
        │
        ▼
  adjustMatchers(value)                                                  [line 79]
        │   for each entry
        ▼
  adjustMatcher(matcher)                                                 [line 51]
        │   matcher === 'self' ?
        │       └── yes ──► returned as is              ── NOT AFFECTED
        │   isString(matcher) ?
        │       └── yes ──► escaped, wildcards expanded ── NOT AFFECTED (see 3.5)
        │   isRegExp(matcher) ?
        │       └── yes ──┐
        ▼                 │
  new RegExp('^' + matcher.source + '$')   ◄── DEFECT: anchors not applied   [line 71]
        │                                      to the whole expression
        ▼
  stored in trustedResourceUrlList


  later, at run time: a URL reaches a resource URL context
  ($templateRequest, $http JSONP, or a bound attribute or property that requires RESOURCE_URL)
        │
        ▼
  $sce.getTrustedResourceUrl(url)  ──►  $sceDelegate.getTrusted(RESOURCE_URL, url)   [line 464]
        │
        ▼
  isResourceUrlAllowedByPolicy(url)                                      [line 311]
        │   urlResolve(url) to an absolute href
        ▼
  matchUrl(matcher, parsedUrl)  ──►  !!matcher.exec(parsedUrl.href)      [line 302]
        │
        ▼
  partial match accepted, URL returned as trusted
```

Callers that reach this check in the 1.8.3 sources:

| Caller | Location | What is loaded |
|---|---|---|
| `$templateRequest` | `src/ng/templateRequest.js:81` | HTML templates. `$templateRequest` is called by `ngInclude` (`src/ng/directive/ngInclude.js:236`), directive `templateUrl` (`src/ng/compile.js:3644`), route `templateUrl` (`src/ngRoute/route.js:788`) and `ngMessagesInclude` (`src/ngMessages/messages.js:602`) |
| `$http` with method `JSONP` | `src/ng/http.js:1382` | a script executed in the page |
| `$compile` bound attributes | `src/ng/compile.js:3814` (`getTrustedAttrContext`) | `src` / `ng-src` on elements other than `img`, `video`, `audio`, `source`, `track`; `form[action]`; `base[href]`; `link[href]`; `xlink:href` on elements other than `image` and `a` |
| `$compile` bound properties (`ng-prop-*`) | `src/ng/compile.js:2018` (`RESOURCE_URL` property list), `:3846` (`getTrustedPropContext`) | properties registered as `RESOURCE_URL`, for example `iframe.src`, `frame.src`, `embed.src`, `object.data`, `link.href`, `base.href`, `form.action`, `formAction` |

### 3.4 Demonstrated effect

Trusted list entry `/http:\/\/example\.com\/foo|http:\/\/example\.org\/.*/`:

| | Adjusted expression |
|---|---|
| Intended | `^(?:http:\/\/example\.com\/foo\|http:\/\/example\.org\/.*)$` |
| Baseline (unfixed) | `^http:\/\/example\.com\/foo\|http:\/\/example\.org\/.*$` |

Measured behavior of the baseline (standalone script in §4.3, and through
`$sce.getTrustedResourceUrl` in headless Chrome in §4.4; both agree):

| URL | Baseline result | Effect |
|---|---|---|
| `http://example.com/foo` | trusted | correct |
| `http://example.org/bar` | trusted | correct |
| `http://example.com/foo2` | **trusted** | first alternative has no end anchor: any suffix is accepted |
| `xhttp://example.org/bar` | **trusted** | last alternative has no start anchor: any prefix is accepted |
| `http://example.net/bar#http://example.org/` | **trusted** | **different host**; the last alternative matches the fragment |
| `http://example.net/bar/http://example.org/baz` | **trusted** | **different host**; the last alternative matches the tail of the path |
| `http://example.net/` | blocked | correct; contains neither alternative |

The two `example.net` rows are the significant ones: the host that serves the resource is
not one the pattern names.

### 3.5 Adjacent code that is correct, and why (blast radius)

The results in this section come from calling `$sce.getTrustedResourceUrl` in headless
Chrome 159, once against the baseline source and once against the fixed source. The
results in §3.6 and §3.7 were obtained the same way.

- **`'self'` matcher.** Returned unchanged by `adjustMatcher` (line 52) and evaluated by
  origin comparison in `matchUrl` (line 303). This is the default trusted list (line 185).
  It never reaches the changed line.
- **String matchers.** The string is passed through `escapeForRegexp`
  (`src/Angular.js:729`), whose character class includes `|`, before the anchors are added.
  Observed: with the string matcher `http://example.com/foo|http://example.org/bar`, the
  URLs `http://example.com/foo`, `http://example.com/foo2` and `http://example.org/bar` are
  all blocked, on baseline and fixed source alike. The `|` is not treated as alternation.
- **RegExp matchers without alternation.** The existing spec `should match entire regex`
  covers this and passes on the baseline and on the fixed source.
- **RegExp matchers with alternation inside a group.** Observed with
  `/http:\/\/(?:example\.com|example\.org)\/foo/`: `http://example.com/foo` is trusted;
  `http://example.com/foo2` and `xhttp://example.org/foo` are blocked. Same on baseline and
  fixed source.
- **RegExp matchers whose alternatives each carry their own `^` and `$`.** Observed with
  `/^http:\/\/example\.com\/foo$|^http:\/\/example\.org\/.*$/`: `http://example.com/foo`
  is trusted; `http://example.com/foo2` and `http://example.net/bar#http://example.org/` are
  blocked. Same on baseline and fixed source.
- **`matchUrl` and `isResourceUrlAllowedByPolicy`** were not changed. With the corrected
  expression the spec in §6.3 passes.

### 3.6 Related path: the banned list (ASSESSED, AFFECTED IN THE OPPOSITE DIRECTION)

The same defect has the opposite effect on `bannedResourceUrlList`: there it makes an
affected pattern block **more** URLs than the pattern, read as a whole-URL match, covers.

#### 3.6.1 How the banned list is used

`isResourceUrlAllowedByPolicy` (`src/ng/sce.js`, lines 311-331) first looks for a trusted
entry that matches the URL. Only if one is found does it then check the banned list, and
any banned entry that matches turns the result back to "not allowed". A banned entry can
therefore only remove URLs from what the trusted list admits.

Banned entries are prepared by the same `adjustMatcher` (called from the setter at line
266) and evaluated by the same `matchUrl`. A banned `RegExp` with top-level alternation
`A|B` is stored on the baseline as `^A|B$`, exactly as a trusted one is.

#### 3.6.2 Why the effect is reversed

In the trusted list, an expression that matches too much admits URLs it should not. In the
banned list, an expression that matches too much blocks URLs it should not. The matching
error is identical; only what a match means is different.

Because each alternative keeps one anchor and loses the other (§3.2), the extra blocking is
lopsided:

- the **first** alternative blocks every URL that *begins with* a match for it;
- the **last** alternative blocks every URL that *ends with* a match for it;
- neither blocks in the other direction.

#### 3.6.3 Observed behavior

All results below are from `$sce.getTrustedResourceUrl` in headless Chrome 159, with the
trusted list set to `[/.*/]` so that only the banned list decides the outcome. Each case
was run on the baseline source and on the fixed source.

**Pattern 1,** alternatives without a trailing `.*`:
`/http:\/\/example\.com\/private|http:\/\/example\.org\/private/`

| URL | Baseline | After the fix | Why, on the baseline |
|---|---|---|---|
| `http://example.com/private` | blocked | blocked | whole-URL match for the first alternative |
| `http://example.org/private` | blocked | blocked | whole-URL match for the last alternative |
| `http://example.com/private/a.html` | **blocked** | **trusted** | begins with the first alternative |
| `http://example.com/private2` | **blocked** | **trusted** | begins with the first alternative |
| `http://example.net/?next=http://example.org/private` | **blocked** | **trusted** | ends with the last alternative, on a different host |
| `http://example.org/private/a.html` | trusted | trusted | begins with the last alternative, but that one is anchored only at the end |
| `xhttp://example.com/private` | trusted | trusted | ends with the first alternative, but that one is anchored only at the start |
| `http://example.com/public` | trusted | trusted | matches neither alternative |

The third and sixth rows show the lopsidedness: on the baseline the same pattern blocks
`/private/a.html` on `example.com` and does not block it on `example.org`, purely because
of which side of the `|` each host was written on.

**Pattern 2,** each alternative ends with `.*`:
`/http:\/\/example\.com\/private.*|http:\/\/example\.org\/private.*/`

| URL | Baseline | After the fix |
|---|---|---|
| `http://example.com/private/a.html` | blocked | blocked |
| `http://example.org/private/a.html` | blocked | blocked |
| `http://example.net/?next=http://example.org/private/x` | **blocked** | **trusted** |
| `http://example.com/public` | trusted | trusted |

With an explicit `.*` the intended prefix ban works on both hosts, before and after the
fix. The one difference is the third row: on the baseline the last alternative also blocks
a URL on another host that merely contains the banned address.

**Pattern 3,** no alternation (control): `/http:\/\/example\.com\/private/`

| URL | Baseline | After the fix |
|---|---|---|
| `http://example.com/private` | blocked | blocked |
| `http://example.com/private/a.html` | trusted | trusted |

Without alternation a banned `RegExp` already required a whole-URL match on the baseline,
and the fix does not change it.

#### 3.6.4 What this means for the fix

- On the baseline this over-blocking does not admit anything. Its effect is that loads
  which the configuration, read as documented, permits are refused.
- After the fix, a banned `RegExp` entry blocks a URL only when the whole URL matches, as
  the documentation quoted in §3.2 states. For Pattern 1 that is three fewer of the eight
  URLs tested; for Pattern 2 it is one fewer of the four.
- A site that wrote a banned pattern like Pattern 1 and observed, on the baseline, that it
  blocked everything under the first alternative's path will find after the fix that it
  blocks only the exact URL. Pattern 2 shows the form that keeps a prefix ban after the
  fix: an explicit `.*` on each alternative. This is the migration point listed in §5.2 and §5.3.

### 3.7 Correspondence with the published advisory

The third-party advisory page referenced by the CVE record gives reproduction steps that use
`$sceDelegateProvider.trustedResourceUrlList()` with a regular expression containing
alternation, and then `$sce.getTrustedResourceUrl` with a crafted URL. Its example matcher
is `/https:\/\/better\.com\/.*|https:\/\/good\.com\/.*/` and its example URLs are
`https://evil.com/scripts.js#https://good.com/` and
`data:text/javascript,alert("HAX")//https://good.com/`.

That matcher and those URLs were run through `$sce.getTrustedResourceUrl` in headless
Chrome 159, once on the baseline source and once on the fixed
source. Three further URLs were added as controls. Only `getTrustedResourceUrl` was
called; nothing was loaded or executed.

| URL | Source | Baseline | After the fix |
|---|---|---|---|
| `https://evil.com/scripts.js#https://good.com/` | advisory | **trusted** | **blocked** |
| `data:text/javascript,alert("HAX")//https://good.com/` | advisory | **trusted** | **blocked** |
| `https://better.com/lib/a.js` | control | trusted | trusted |
| `https://good.com/lib/b.js` | control | trusted | trusted |
| `https://evil.com/` | control | blocked | blocked |

The advisory's example therefore reproduces on `v1.8.3`, and the one-line change in §5.1
makes both of its example URLs blocked while the two legitimate URLs stay trusted.


---

## 4. Step-by-Step Reproduction Steps

These are the steps that were run for this report. Working directory is the repository
root unless stated otherwise.

### 4.1 Prerequisites

| Requirement | Value used |
|---|---|
| Node.js | **16.20.2** |
| Yarn | **1.22.22** (classic) |
| npm | **6.14.18** |
| Browser | Google Chrome, headless. Results below were produced with Chrome 158 and 159 (macOS, arm64). |
| Baseline | tag `v1.8.3`, commit `cf16b241e` |
| Configuration | `trustedResourceUrlList([/http:\/\/example\.com\/foo\|http:\/\/example\.org\/.*/])`, empty banned list |
| Network | Required for `yarn install` only. No server is needed for §4.3 and §4.4. |

### 4.2 Obtain the unfixed baseline

```bash
git clone https://github.com/angular/angular.js.git
cd angular.js
git checkout v1.8.3
```

### 4.3 Observe the defect directly

This is the minimal trigger, independent of the AngularJS build. Write `repro.js` to a
scratch directory:

```js
// reproduces the RegExp branch of adjustMatcher in src/ng/sce.js
function adjustMatcher(matcher) {
  return new RegExp('^' + matcher.source + '$');
}

var matcher = /http:\/\/example\.com\/foo|http:\/\/example\.org\/.*/;
var adjusted = adjustMatcher(matcher);
console.log('adjusted : ' + adjusted.source);

[
  'http://example.com/foo',
  'http://example.org/bar',
  'http://example.com/foo2',
  'xhttp://example.org/bar',
  'http://example.net/bar#http://example.org/',
  'http://example.net/bar/http://example.org/baz',
  'http://example.net/'
].forEach(function(url) {
  console.log((adjusted.exec(url) ? 'match    : ' : 'no match : ') + url);
});
```

Run it:

```bash
node repro.js
```

Observed output:

```
adjusted : ^http:\/\/example\.com\/foo|http:\/\/example\.org\/.*$
match    : http://example.com/foo
match    : http://example.org/bar
match    : http://example.com/foo2
match    : xhttp://example.org/bar
match    : http://example.net/bar#http://example.org/
match    : http://example.net/bar/http://example.org/baz
no match : http://example.net/
```

Four URLs that are not whole-string matches for either alternative are accepted.

### 4.4 Reproduce through AngularJS's own API

1. From the repository root on the unfixed baseline, install dependencies:

   ```bash
   yarn install --frozen-lockfile
   ```

2. Apply the spec in §6.3 to `test/ng/sceSpecs.js`.

3. Run the core unit suite in headless Chrome:

   ```bash
   export PATH=$PWD/node_modules/.bin:$PATH
   grunt test:jqlite --browsers=ChromeHeadless --reporters=dots
   ```

The run reports the new spec as failed. The lines below are abridged from the run; see
§6.1 for the verbatim output:

```
SCE $sceDelegate resource url policies regex matcher
  should match entire regex when it contains alternation FAILED
Executed 6220 of 6220 (4 FAILED)
```

Three of the four failures are `datetime-local` input specs that failed in every run made
for this report, on Chrome 158 and 159, with and without this change (see §6.4).


---

## 5. Remediation Details & Remediation Code

### 5.1 Primary fix

Wrap the matcher's source in a non-capturing group before adding the anchors, so that `^`
and `$` apply to the whole expression regardless of what operators it contains.

**File:** `src/ng/sce.js`

```diff
@@ -68,7 +68,7 @@ function adjustMatcher(matcher) {
     // The only other type of matcher allowed is a Regexp.
     // Match entire URL / disallow partial matches.
     // Flags are reset (i.e. no global, ignoreCase or multiline)
-    return new RegExp('^' + matcher.source + '$');
+    return new RegExp('^(?:' + matcher.source + ')$');
   } else {
     throw $sceMinErr('imatcher',
         'Matchers may only be "self", string patterns or RegExp objects');
```

**What the hunk enforces.** `(?: ... )` is a grouping construct with higher precedence than
alternation. With it, a source `A|B` becomes `^(?:A|B)$`, and a URL is accepted only if the
whole of it matches `A` or the whole of it matches `B`. A non-capturing group does not add a
capture group, so the numbering of capture groups in the application's own expression is
unchanged (checked in Node with `/(a)b\1|(c)d\2/`: `aba` and `cdc` match and `abc` does
not, before and after).
The existing comment already describes the resulting behavior, so it is left as is.

**Scope.** One line. The string-matcher branch is not touched: it escapes `|` and so never
produces alternation.

Standalone check of the adjusted expression after the change:

```
adjusted : ^(?:http:\/\/example\.com\/foo|http:\/\/example\.org\/.*)$
match    : http://example.com/foo
match    : http://example.org/bar
no match : http://example.com/foo2
no match : xhttp://example.org/bar
no match : http://example.net/bar#http://example.org/
no match : http://example.net/bar/http://example.org/baz
no match : http://example.net/
```

### 5.2 Behavior change for legitimate callers

In the tests made for this report, only `RegExp` matchers with top-level alternation
behaved differently after the change. Three consequences worth stating plainly:

1. **Trusted list: URLs that relied on a partial match are now blocked.** An application
   whose trusted pattern is `A|B` and whose real resource URLs are longer than `A` or
   carry a prefix before `B` worked only because of the defect. Those loads will now fail
   with `$sce:insecurl`. The remedy is to write the pattern for the whole URL, for example
   by ending each alternative with `.*` where a path prefix is intended.
2. **Banned list: an affected pattern now blocks fewer URLs** (§3.6). A banned entry such
   as `/http:\/\/example\.com\/private|.../` blocked `http://example.com/private/a.html` and
   `http://example.com/private2` on the baseline; after the fix it blocks neither of them,
   and still blocks `http://example.com/private` itself. Sites using alternation in the
   banned list should add an explicit `.*` where a prefix ban is intended. This is
   the one migration hazard that loosens rather than tightens, and it should be called out
   in release notes.
3. **The other matcher forms tested gave the same results before and after:** a string
   matcher, a `RegExp` without alternation, one with grouped alternation, and one with
   individually anchored alternatives (§3.5).

The `source` of the stored expression changes for every `RegExp` matcher (it gains
`(?:` and `)`). This is observable: when called without arguments,
`$sceDelegateProvider.trustedResourceUrlList()` and `bannedResourceUrlList()` return the
adjusted expressions, not the list as supplied (`src/ng/sce.js`, lines 212-217). Observed
in headless Chrome: after setting the lists to `[/a|b/]` and `[/c/]`, the getters return
expressions with sources `^a|b$` and `^c$` on the baseline, and `^(?:a|b)$` and `^(?:c)$`
after the fix.

### 5.3 Warning for users before taking this fix

The fix changes which URLs are accepted or blocked for configurations that contain an
affected pattern. The previous results for those patterns contradicted the documentation
(§3.2), so the change is a correction, not a regression. It is still a change in behavior
for those configurations, and they must be reviewed **before** the fix is applied.

**Who is affected.** In the tests made for this report, results changed only for a
`RegExp` matcher (not a string) with top-level alternation, meaning a `|` that acts as
"or" and is not inside a group. Such a matcher can be passed to
`$sceDelegateProvider.trustedResourceUrlList` or `bannedResourceUrlList`, or through
`resourceUrlWhitelist` and `resourceUrlBlacklist`, which the 1.8.3 source defines as
deprecated accessors for the same two methods (`src/ng/sce.js`, lines 230 and 282). The
default `'self'`, string matchers, `RegExp` matchers without alternation, and `RegExp`
matchers with the alternation inside a group gave the same results before and after
(§3.5). A `|` that is escaped (`\|`) or inside a character class (`[|]`) is not
alternation; both forms were checked in Node and matched the same before and after.

**What changes for an affected configuration.**

| List | Before the fix | After the fix | Consequence | Action |
|---|---|---|---|---|
| Trusted | A URL is accepted if it begins with the first alternative, ends with the last, or, with three alternatives, contains the middle one anywhere (§3.2) | A URL is accepted only if the whole URL matches one alternative | Resource loads that only passed through a partial match now fail with `$sce:insecurl` | Write each alternative to cover the whole URL, for example with a trailing `.*` where a path prefix is intended |
| Banned | A URL is blocked if it begins with the first alternative or ends with the last | A URL is blocked only if the whole URL matches one alternative | **URLs that were blocked through a partial match are no longer blocked** (§3.6) | Add `.*` to each alternative where a prefix ban is intended, **before** applying the fix |

The banned-list row is the one that needs attention first. There the fix removes blocking
that the site may be relying on, and nothing fails visibly when it happens: a previously
refused URL is simply accepted. In the trusted-list row the effect is a visible error.

**Order of work for an affected site.**

1. List every `RegExp` matcher with top-level alternation in both lists.
2. Rewrite each banned-list pattern so that it blocks the intended URLs under whole-URL
   matching. Pattern 2 in §3.6.3 is a tested example: with `.*` on each alternative, the
   prefix ban holds both before and after the fix.
3. Rewrite each trusted-list pattern so that it accepts the intended URLs under whole-URL
   matching.
4. Apply the fix and confirm the application's resource loads.

In the tested examples, a pattern with `.*` on each alternative gave the same result for
its intended URLs before and after the fix: Pattern 2 in §3.6.3 for the banned list, and
the trusted-list pattern in §3.7 for `https://good.com/...` and `https://better.com/...`.
A rewrite of that form can therefore be deployed first, on the unfixed version.

Rewriting the patterns does **not** remove the defect on the unfixed version. The
trusted-list pattern in §3.7 already has `.*` on each alternative, and on the baseline it
still accepts both crafted URLs. Pattern 2 in §3.6.3 still blocks a URL on another host on
the baseline. Only the code change in §5.1 corrects those results.

### 5.4 Out of scope

- No documentation text was changed. The existing wording already promises whole-URL
  matching.
- The three failing `datetime-local` specs (§6.4) fail without this change as well and
  were not touched.

---

## 6. Verification & Testing

### 6.1 Before: baseline, unfixed

Tag `v1.8.3` plus the spec in §6.3, Node 16.20.2, HeadlessChrome 159. Command as §4.4,
extended to all four core suites:

```bash
grunt test:jqlite test:jquery test:jquery-2.2 test:jquery-2.1 --force --browsers=ChromeHeadless --reporters=dots
```

Summary lines, condensed from the run log:

```
tests:jqlite       Executed 6220 of 6220 (4 FAILED)
tests:jquery       Executed 6224 of 6224 (4 FAILED)
tests:jquery-2.2   Executed 6220 of 6220 (4 FAILED)
tests:jquery-2.1   Executed 6220 of 6220 (4 FAILED)
```

Captured failure output for the new spec, verbatim from the jqLite run and identical in
all four suites:

```
HeadlessChrome 159.0.0 (Mac OS X 10.15.7) SCE $sceDelegate resource url policies regex matcher should match entire regex when it contains alternation FAILED
	Expected function to throw $sceMinErr('insecurl') matching /Blocked loading resource from url not allowed by \$sceDelegate policy\.  URL: http:\/\/example\.com\/foo2/.
	    at test/ng/sceSpecs.js:418:69
	    at forEach (src/Angular.js:249:20)
	    at UserContext.<anonymous> (test/ng/sceSpecs.js:411:11)
	    at Object.invoke (src/auto/injector.js:944:19)
	Expected function to throw $sceMinErr('insecurl') matching /Blocked loading resource from url not allowed by \$sceDelegate policy\.  URL: xhttp:\/\/example\.org\/bar/.
	    at test/ng/sceSpecs.js:418:69
	    at forEach (src/Angular.js:249:20)
	    at UserContext.<anonymous> (test/ng/sceSpecs.js:411:11)
	    at Object.invoke (src/auto/injector.js:944:19)
	Expected function to throw $sceMinErr('insecurl') matching /Blocked loading resource from url not allowed by \$sceDelegate policy\.  URL: http:\/\/example\.net\/bar#http:\/\/example\.org\//.
	    at test/ng/sceSpecs.js:418:69
	    at forEach (src/Angular.js:249:20)
	    at UserContext.<anonymous> (test/ng/sceSpecs.js:411:11)
	    at Object.invoke (src/auto/injector.js:944:19)
	Expected function to throw $sceMinErr('insecurl') matching /Blocked loading resource from url not allowed by \$sceDelegate policy\.  URL: http:\/\/example\.net\/bar\/http:\/\/example\.org\/baz/.
	    at test/ng/sceSpecs.js:418:69
	    at forEach (src/Angular.js:249:20)
	    at UserContext.<anonymous> (test/ng/sceSpecs.js:411:11)
	    at Object.invoke (src/auto/injector.js:944:19)
```

Each line is a URL for which `$sce.getTrustedResourceUrl` returned instead of throwing.
The spec's other three expectations (two URLs that must be trusted, and
`http://example.net/`, which must be blocked) **held on the baseline**, as intended: they
guard against over-correction and are not proving checks.

### 6.2 After: with the fix applied

Same command, same toolchain. Summary lines, condensed from the run log:

```
tests:jqlite       Executed 6220 of 6220 (3 FAILED)
tests:jquery       Executed 6224 of 6224 (3 FAILED)
tests:jquery-2.2   Executed 6220 of 6220 (3 FAILED)
tests:jquery-2.1   Executed 6220 of 6220 (3 FAILED)
```

The new spec passes in all four suites. The 3 remaining failures per suite are the
`datetime-local` specs described in §6.4. Re-running §4.3 with the changed line yields the
output shown in §5.1.

### 6.3 Tests added

**File:** `test/ng/sceSpecs.js` (+20 lines, 0 deletions), inside the existing
`describe('regex matcher')` block. The core spec files run under four Karma
configurations, so the one spec executes four times.

```js
      it('should match entire regex when it contains alternation', runTest(
        {
          trustedUrls: [/http:\/\/example\.com\/foo|http:\/\/example\.org\/.*/],
          bannedUrls: []
        }, function($sce) {
          expect($sce.getTrustedResourceUrl('http://example.com/foo')).toEqual('http://example.com/foo');
          expect($sce.getTrustedResourceUrl('http://example.org/bar')).toEqual('http://example.org/bar');
          forEach([
            'http://example.com/foo2',
            'xhttp://example.org/bar',
            'http://example.net/bar#http://example.org/',
            'http://example.net/bar/http://example.org/baz',
            'http://example.net/'
          ], function(url) {
            expect(function() { $sce.getTrustedResourceUrl(url); }).toThrowMinErr(
              '$sce', 'insecurl', 'Blocked loading resource from url not allowed by $sceDelegate policy.  URL: ' + url);
          });
        }
      ));
```

| Expectation | Asserts | Baseline |
|---|---|---|
| `http://example.com/foo` is returned | The first alternative still matches a whole URL. Guards against over-restriction. | **held** (guard) |
| `http://example.org/bar` is returned | The second alternative still matches a whole URL. Guards against over-restriction. | **held** (guard) |
| `http://example.com/foo2` throws `insecurl` | The first alternative is anchored at the end. | failed |
| `xhttp://example.org/bar` throws `insecurl` | The last alternative is anchored at the start. | failed |
| `http://example.net/bar#http://example.org/` throws `insecurl` | A URL on another host is not accepted through its fragment. | failed |
| `http://example.net/bar/http://example.org/baz` throws `insecurl` | A URL on another host is not accepted through its path. | failed |
| `http://example.net/` throws `insecurl` | An unrelated URL is blocked. | **held** (guard) |

**Design note.** The spec goes through the public `$sce.getTrustedResourceUrl` API and
asserts accept and reject decisions. It does not assert the text of the adjusted
expression, so an alternative correct implementation would still pass. The pattern's first
alternative deliberately does not end in `.*`, because a trailing `.*` hides the missing
end anchor.

Command:

```bash
grunt test:jqlite test:jquery test:jquery-2.2 test:jquery-2.1 --force --browsers=ChromeHeadless --reporters=dots
```

### 6.4 Regression: rebuild and full run

After the fix, the distribution was rebuilt and the test chain rerun:

```bash
grunt package
grunt test:unit test:promises-aplus tests:docs --force --browsers=ChromeHeadless --reporters=dots
```

`grunt package` exited 0, and the rebuilt `build/angular.js` contains the changed line.

| Gate | Result |
|---|---|
| Core unit, jqLite | 6220 run, **3 failed** (pre-existing, see below) |
| Core unit, jQuery (latest) | 6224 run, **3 failed** (same 3) |
| Core unit, jQuery 2.2 | 6220 run, **3 failed** (same 3) |
| Core unit, jQuery 2.1 | 6220 run, **3 failed** (same 3) |
| Modules (built bundles) | 673 run, 0 failed |
| Modules, ngAnimate | 552 run, 0 failed |
| Modules, ngMock | 279 run, 0 failed |
| Promises/A+ | passed (the task suppresses its test count) |
| Docs app | 15 run, 0 failed |
| ESLint on `src/ng/sce.js` and `test/ng/sceSpecs.js` | no findings |
| End-to-end (Protractor) | **not run** |
| i18n tooling tests (`yarn test-i18n`, `yarn test-i18n-ucd`) | **not run** |

The 3 failures per core suite are in `test/ng/directive/inputSpec.js` (lines 1266, 1480,
1493 and 1499). Each expects a `datetime-local` value such as `2013-12-31T23:59:59.500`
and reads back `2013-12-31T23:59:59.5`. The same 3 specs fail on the untouched `v1.8.3`
tree (run with HeadlessChrome 158 before any change in this report was made: 6219 run, 3
failed in the jqLite suite), so they are not caused by it. Their cause was not
investigated.

## References

The CVE record and the NVD record were retrieved on 2026-12-15.

- CVE record (MITRE API): `https://cveawg.mitre.org/api/cve/CVE-2026-11998`
- NVD record: `https://nvd.nist.gov/vuln/detail/CVE-2026-11998` (read through the NVD API, `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-11998`)
- Third-party advisory and proof of concept: listed in the `references` of the CVE record above.
- AngularJS end-of-life announcement cited by the CVE record: `https://docs.angularjs.org/misc/version-support-status`
- AngularJS `$sce` documentation, "Format of items in trustedResourceUrlList/bannedResourceUrlList": `src/ng/sce.js`, from line 685 in `v1.8.3`
- AngularJS `$sceDelegateProvider.trustedResourceUrlList` and `bannedResourceUrlList`: `src/ng/sce.js`

## Contact

Security Vulnerability Research and Remediation Author: Jinwoo Hwang ([https://JinwooHwang.com](https://jinwoohwang.com/))
