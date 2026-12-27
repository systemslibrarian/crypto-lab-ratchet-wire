def predict(scenario) -> list[bool]:
    info = scenario.info()
    sender = {}  # for each message: the phone that sent it

    for number, step in enumerate(info["history"], 1):
        print(number, step)
        if step["event"] == "send":
            sender[step["message"]] = step["by"]
        # TODO: also handle "receive" and "copy_state".
        # Which keys does each phone hold after every step? Which keys are in the copy?

    # One answer for each message, in this order: True if the attacker can read it.
    # For now this says that nothing can be read.
    return [False for name in info["messages"]]
