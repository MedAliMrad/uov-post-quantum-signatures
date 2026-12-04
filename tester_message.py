"""Signer un message, puis essayer de tromper la verification.

Lancer depuis le dossier du projet :
    python tester_message.py
"""
from uov_toy import Params, keygen, sign, verify
from uov_toy.scheme import Signature, hash_to_field

p = Params(q=16, v=12, o=6)
pk, sk = keygen(p)                       # Alice cree sa cle secrete et sa cle publique
print(f"Cles creees : cle publique {len(pk.to_bytes())} octets, "
      f"cle secrete {len(sk.to_bytes())} octets")

message = input("\nMessage d'Alice : ") or "Quantum is the future"
sig = sign(sk, message.encode())         # Alice signe avec sk
h = hash_to_field(p, sig.salt, message.encode())

print("\n--- ALICE (cle secrete) ---")
print("h (hash du message)  :", h)
print("signature s          :", list(sig.s))
print("essais de vinaigre   :", sig.attempts)

print("\n--- BOB (cle publique seulement) ---")
print("P(s)                 :", pk.evaluate(sig.s))
print("P(s) == h ?          :", pk.evaluate(sig.s) == h)
print("verify(...)          :", "ACCEPTEE" if verify(pk, message.encode(), sig) else "REJETEE")

print("\n--- EVE essaie de tricher ---")
while True:
    faux = input("\nMessage modifie a tester (Entree pour passer) : ")
    if not faux:
        break
    ok = verify(pk, faux.encode(), sig)
    print("Nouveau h :", hash_to_field(p, sig.salt, faux.encode()))
    print("Resultat  :", "ACCEPTEE" if ok else "REJETEE")

s = list(sig.s)
s[0] = (s[0] + 1) % p.q                  # on change un seul nombre de la signature
print("\nSignature avec 1 nombre change :",
      "ACCEPTEE" if verify(pk, message.encode(), Signature(tuple(s), sig.salt)) else "REJETEE")
pk_eve, _ = keygen(p)                    # une autre paire de cles
print("Verification avec une autre cle publique :",
      "ACCEPTEE" if verify(pk_eve, message.encode(), sig) else "REJETEE")
