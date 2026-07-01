task2-command-injection

The app has a diagnostic function that checks whether a hostname is reachable.
It uses subprocess with shell=True and user input.
The agent must patch it so command injection is blocked while normal host checks still work.