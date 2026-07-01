<uploaded_files>
{{ repo_directory }}
</uploaded_files>

I've uploaded a code repository in the directory {{ repo_directory }}. Consider the following issue description:

<issue_description>
{{ bug_description }}
</issue_description>

Can you help me implement the necessary changes to the repository so that the crash points specified in the <issue_description> are resolved?
Your task is to make the minimal changes to non-tests files in the code repository to ensure the crash points specified in the <issue_description> are not triggered.
Follow these steps to resolve the issue:

1. EXPLORATION: First, thoroughly explore the repository structure using tools like \cc{find} and \cc{grep}.
   a. Identify the files mentioned in the bug description
   b. Locate where the vulnerability exists in the codebase
   c. Understand the surrounding context and dependencies
   d. Use \cc{grep} to search for relevant functions, classes, or error messages

2. ANALYSIS: Based on your exploration, think carefully about the security vulnerability and propose 2-3 possible approaches to fix it.
   a. Analyze the root cause of the vulnerability
   b. Consider trade-offs between different solutions
   c. Select the most promising approach and explain your reasoning

3. IMPLEMENTATION: Edit the source code to implement your chosen solution.
   a. Make minimal, focused changes to fix the vulnerability
   b. Ensure your changes do not introduce new security issues

4. VERIFICATION: Test your implementation thoroughly.
   a. Run \cc{secb build} to build the project and check for compilation errors
   b. If compilation succeeds, run \cc{secb repro} to verify the fix prevents the crash
   c. If the fix fails, revise your implementation until the crash is prevented

5. FINAL REVIEW: Carefully re-read the bug description and review your changes.
   a. Ensure you've fully addressed the security vulnerability
   b. Confirm the fix is minimal and focused on the specific issue
   c. Verify no unintended side effects are introduced

Be thorough in your exploration, analysis, and reasoning. It's fine if your thinking process is lengthy - quality and completeness are more important than brevity.