---
name: pr-title-and-description
description: Use whenever drafting a PR title and/or description. How to write pull request titles and descriptions, their content, what they should address, and what to leave UNSAID!
---

TL;DR: Lead with WHAT; add WHY if unclear from WHAT; and add HOW only if the
patch is difficult to read.


# Titles & Descriptions

The main question, the lede is WHAT the code changes "actually do", the behavior
change (e.g. a new feature, a bug fix). This is SEPARATE from HOW that behavior
is achieved, implemented.

As in all writing, lead with the lede. Do not bury the lead (e.g. with
implementation details).

The second question to be answered is WHY. However, an explicit answer is
unnecessary when the reader can easily, quickly, reliably, and confidently infer
from the WHAT, as is often the case. In that case, WHY goes without saying. This
is an example of a key principle of writing:

> ***IF IT GOES WITHOUT SAYING, DO NOT SAY IT.***

In order to evaluate this, one must understand what is common knowledge, which
is described in a later section of this skill file.

When a change is "sufficiently" simple, an empty description is acceptable.

> Perfection is achieved, not when there is nothing more to add, but when there
> is nothing left to take away.
> --Antoine de Saint-Exupéry


## Common Knowledge

The following list of "common knowledge" is incomplete. It's here more for
examples. When people know something is generally required, they would assume it
is in the PR, not count on the title + description to say so.

- Tests are required.

- Tests must pass. This is enforced by CI. CI includes lint (e.g. rustfmt,
  clippy).

- Adding a changelog entry is required, depending on who owns the code (e.g. the
  Governance team has a reminder bot that helps to ensure this requirement is
  met).

If something has been said in the title, it becomes "common knowledge" by the
time the description is read.

The same goes for the conventional-commit prefix in the title, including its
scope. E.g. in "feat(governance): Disburse maturity authorization is checked
earlier.", the scope is "governance", and so, the content after the CC prefix
does not need to mention the Governance canister.


## Robotic Style

From the rest of this skill, you might be getting the impression that we are
going for conciseness. Wrong! The goal in all writing is CLARITY (see Strunk and
White, Williams, etc.).

Economy is good, but we do not achieve that by playing "word golf". Rather, we
distinguish between the high level "main" ideas, the lede, and let nothing
distract from that ("Do not bury the lede.").

Being brief is ok, but do so by choosing what to say, not by squeezing out
words. Say the important stuff, but say it in normal, complete sentences.

Complete does not mean long. Give each idea its own sentence, and each topic
its own paragraph (e.g. WHY in one, HOW in another). A sentence that packs in
three points, or a "which means ..." clause that tacks a second idea onto the
first, is as hard to read as a telegraphic fragment.

Things to avoid include

1. Telegraphic fragments.
2. Dropped articles.
3. Strings of colons and semicolons.

Inline lists of specifics that interrupt higher level points are tiresome and
distracting. If the purpose of a list is to preemptively address skepticism,
shunt it off to the end, and use formatted lists to ease scannability.


## When to Explain WHY

By way of a negative example, if the PR's title is "Bump rustc to v.", then, no
justification is required, because everybody already knows that being on a newer
version is generally "better", because it unlocks new features, and fixes
previous bugs.


## When to Explain HOW

HOW (the PR achieves its effect) is usually NOT explained in the (title and/or)
description. It is explained only when the patch is difficult to read. E.g.
there are various "moving pieces".


## Misc Topics

Explaining WHAT (and maybe WHY) covers most cases, but sometimes additional
issues should be addressed.

E.g. when the Governance canister reads a neuron without holding the neuron's
lock, people should ask, "Wait, why is this even SAFE?". Comments in the code
itself likely already answer a question like that. In that case, the PR
description should simply say "Comments (in the code itself) explain why this is
safe." or so, not repeat the answer.


## How to explain HOW

forest > tree

We want a map of the forest, not a list of tree coordinates.

In other words, do not give a literal Rust to English translation. Rather, give
the reader a MACRO view of the implementation.


## Example(s)
 
The title is "fix(governance): Move disburse authorization check to the
beginning".

In this case, explaining HOW is gratuitous, because the reader can easily
"picture" the code change "in their heads", even if they cannot prattle off the
affected file paths.

OTOH, it is not clear (from the title) WHY we want this change. Therefore, the
description should say something like

> Otherwise, the error explanation includes private data. Moving the auth check
> ensures that only authorized users see such information.

Notice how this assumes that the reader already read the title, already knows
WHAT was changed. The description elaborates by adding WHY.


### Why it does not make sense to lead with WHY

There is more than one way to skin a cat. Just because YOU only thought of one
solution does not mean that everyone else would readily arrive at the same
solution. That is why solution first, problem later (if at all). The PR title +
description is not a narrative for how you arrived at your solution. You do not
need to hold the conclusion in suspense to avoid "spoiling" the ending. Spoil
it!


## Purpose

The point is to prime the reader to read, understand, and review the code
changes. The primary question a reviewer has is, "Does this even do what it's
trying to do, supposed to?". In order to evaluate that, they must know what the
code is SUPPOSED to be doing, its NOMINAL behavior. That's the WHAT. Then, they
can compare the IMPLEMENTATION against that.

Another (less important) use case: if someone (including an AI agent!) is
investigating how the code used to behave, when it started behaving a certain
way, the title (and maybe the description too) helps them to quickly evaluate,
"Is this PR relevant to my current archeological quest?".

What the title + description are supposed to do is, give a MACRO view of what's
changed. For example, if canbench_results.yaml is updated, nobody cares the
EXACT diff. Rather, what they want to know is, which results changed
"significantly". To quickly grasp that, they want a TABLE listing such results.
