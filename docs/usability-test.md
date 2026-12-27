# Usability test

A plan the team can run in January and February 2027. **No session has been run yet**; the results section stays empty until real people have taken part.

## Goal

Find out whether someone who has not used the app before can analyse evidence, find what matters and hand in a report without help, and what gets in their way.

## Who and how

| | |
|---|---|
| Participants | At least 5: a mix of IT or security students and, if possible, someone with forensic experience. Not the four team members |
| Length | About 40 minutes each |
| Team roles | One person guides, one takes notes and times |
| Evidence | The built-in synthetic demo and a public NIST image only. Never a participant's phone |
| Computer | One prepared by the team, so installation is not part of this test |

**Consent.** Tell each participant what will be recorded (times, notes, answers), that the app is being tested and not them, that they can stop at any time, and that the report will call them P1, P2 and so on. Record the screen only if they agree. Start only after they say yes.

## Prepare (10 minutes before each session)

1. Install the app and check that **Tool readiness** shows the tools as ready. Start Docker Desktop if Plaso is included.
2. Make the demo evidence: `.\.venv\Scripts\python.exe -m mobile_df.cli demo --output output\usability`. Participants use the folder `output\usability\fixture\evidence`.
3. In Settings choose a new, empty case folder and set the YARA rules file to `output\usability\fixture\demo.yar`. Leave the image offset at 0.
4. Put one public disk image, for example a NIST `dfr` image, in a folder with a simple name.
5. Go through all the tasks once yourself.

## Tasks

Read each task aloud and give it on paper. Do not explain the screen. Ask the participant to say what they are thinking. Help only after two minutes without progress, and note it.

| # | Task | Done when |
|---|---|---|
| 1 | "Start an analysis of the evidence folder on the desk card." | The analysis is running |
| 2 | "Was the evidence changed by the analysis? How do you know?" | They point to the integrity result |
| 3 | "What did the text message on this phone say, and who sent it?" | Correct text and number |
| 4 | "Which tools reported that message?" | They name every tool listed |
| 5 | "One tool did not do everything, or was not used. Which one, and why?" | A tool and its reason |
| 6 | "Is there anything the app wants you to look at? Does it prove a crime?" | They open the leads and say a lead is not proof |
| 7 | "Make a report you could print and sign, with your participant number as the examiner." | The PDF is open |
| 8 | "Analyse the disk image and name one deleted file." | A file marked as deleted |

## Record for each task

| Participant | Task | Finished alone / with help / not finished | Time | Wrong turns | What they said |
|---|---|---|---|---|---|
| P1 | 1 | | | | |

## Questions afterwards

System Usability Scale: each answer from 1 (strongly disagree) to 5 (strongly agree).

1. I think that I would like to use this app frequently.
2. I found the app unnecessarily complex.
3. I thought the app was easy to use.
4. I think that I would need the support of a technical person to be able to use this app.
5. I found the various functions in this app were well integrated.
6. I thought there was too much inconsistency in this app.
7. I would imagine that most people would learn to use this app very quickly.
8. I found the app very cumbersome to use.
9. I felt very confident using the app.
10. I needed to learn a lot of things before I could get going with this app.

**Score for one participant:** for questions 1, 3, 5, 7 and 9 take the answer minus 1; for 2, 4, 6, 8 and 10 take 5 minus the answer; add all ten and multiply by 2.5. The result is between 0 and 100, and is not a percentage. An average of about 68 is commonly taken as typical (Brooke, 1996; Sauro, 2011). With five people, treat it as a rough indication.

Then ask: What was hardest? What did you expect that was missing? Was any word unclear?

## After the sessions

1. For each task, count how many finished alone and give the middle (median) time.
2. List each problem once, with how many people met it, and rate it: **blocks the task**, **slows people down** or **small**.
3. Open an issue for each problem worth fixing, fix the blocking ones, and repeat the affected tasks with one or two new people.

## Results

| Task | Finished alone | With help | Not finished | Median time |
|---|---|---|---|---|
| *No sessions yet* | | | | |

Average SUS score: *not measured yet*.

## References

- Brooke, J. (1996). SUS: A "quick and dirty" usability scale. In P. W. Jordan, B. Thomas, B. A. Weerdmeester, & I. L. McClelland (Eds.), *Usability evaluation in industry* (pp. 189–194). Taylor & Francis.
- Sauro, J. (2011). *A practical guide to the System Usability Scale*. Measuring Usability LLC.
