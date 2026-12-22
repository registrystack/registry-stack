# Use the same journey checks twice

Open a writable copy of this directory in a build of Studio that supports
shared activities. Two releases are already installed. **North** supplies the
district service. **Pair** supplies two steps that find a selected journey
and check its stop. The receiving office starts with no procedure or draft.

1. Choose **Pupil registered**. The shared activity needs an application
   reference. A pupil alone does not identify which application to check.
2. Choose **Change start**, then **Application submitted**.
   Select **Preview copy · Pair · North**.
3. Choose **Add work after Conditional** and preview the same copy again.
   You should now see two stop checks, each waiting one day. Use **Undo**
   and **Redo** to remove and restore the second pair.
4. Choose **Change wait · Check whether the stop is served · 2**. Set **Days** to **2** and
   choose **Done**. The first wait should still be one day.
5. Choose **Preview draft**, then **Save draft**. Close and reopen the
   project. Each stop check should use the journey found by its own pair.
   The one-day and two-day waits should both be visible.

This saves unfinished work. The receiving office still chooses each ending,
who handles it and what to do at the deadline. Write local examples and
check the expected results before promoting the draft.

For the offline export and installation steps, see
[Share the two reads with another office](../journey-office/README.md#share-the-two-reads-with-another-office).
Review the publisher and both releases before using them. A local copy
does not grant access to the district service.
