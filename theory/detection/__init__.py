"""Testing detection rules against recorded attack logs, offline.

    recordings  the attack logs, read from the local SigmaHQ clone
    evaluate    does this Sigma rule fire on this event?
    coverage    which of an actor's techniques have a rule that fires?
    save        commit a proven rule and its evidence to a Git repository

Needs the `detect` extra (pySigma): pip install -e ".[detect]"
"""
