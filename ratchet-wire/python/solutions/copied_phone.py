def predict(scenario) -> list[bool]:
    info = scenario.info()
    own = {"Alice": 1, "Bob": 0}    # the number of the chain in which each phone sends now
    known = {"Alice": 0, "Bob": 0}  # the newest chain of the other phone that each phone has seen
    chain_of = {}                   # for each message: its sender and the number of its chain
    received = set()                # the messages that have arrived

    for step in info["history"]:
        if step["event"] == "send":
            chain_of[step["message"]] = (step["by"], own[step["by"]])
        elif step["event"] == "receive":
            phone, name = step["by"], step["message"]
            received.add(name)
            if chain_of[name][1] > known[phone]:
                # The first message of a new chain: this phone makes a new key pair and a new chain.
                known[phone] = chain_of[name][1]
                own[phone] += 1
        else:  # "copy_state": write down where the copied phone is at this moment
            victim = step["phone"]
            own_chain, newest = own[victim], known[victim]
            gone = set(received) | {name for name, (sender, _) in chain_of.items() if sender == victim}

    answers = []
    for name in info["messages"]:
        sender, chain = chain_of[name]
        if name in gone:
            answers.append(False)  # the key was used and deleted before the copy
        elif sender == victim:
            answers.append(chain == own_chain)  # the copied sending chain only runs forward
        else:
            # The copied private key also opens the next chain of the other phone, but no later one.
            answers.append(chain <= newest + 1)
    return answers
