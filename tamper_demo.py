from database import run, log, verify_log

log("DEMO", "TAMPER_DEMO", "original entry")
row, = run("SELECT MAX(rowid) FROM events")[0]
print("Before edit :", verify_log())
run("UPDATE events SET detail='changed by attacker' WHERE rowid=?", (row,))
print("After edit  :", verify_log())
run("UPDATE events SET detail='original entry' WHERE rowid=?", (row,))
print("Restored    :", verify_log())
