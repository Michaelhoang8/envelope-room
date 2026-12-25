# Envelope Room

Your messages pass through a lot of strangers' computers. What stops them from reading or changing them on the way?

**[Can you mess with the mail?](letters/)** puts you in the stranger's shoes. Ana is writing to Ben, and every letter goes through your hands. Try to change one, copy one, deliver them out of order, or fake one, and see what gets past him.

![Sealing letters, tampering with them and faking one from Ana](docs/images/letters.webp)

Download [`letters/index.html`](letters/index.html) and open it. There's nothing to install.

Nothing here is pretend. The page really locks and opens the letters with HPKE, a published encryption standard, and shows you the numbers as it goes. Almost everything you try gets caught. One trick works, and there's a switch that fixes it.

## Do two different libraries agree?

The repo also has a workbench that locks 257 messages with a Rust library and opens them with a Go library, and then the other way round. You can break something on purpose first, like the seal or the password, and see exactly which message fails and what happens next.

![One changed seal out of 258 messages, with the byte that's different](docs/images/workbench.jpg)

```sh
python scripts/build.py
python scripts/seed_demo.py --workspace .runtime/demo
python run.py --workspace .runtime/demo --port 8918
```

Then open <http://127.0.0.1:8918>. You need Python 3.12 or newer, Rust and Go.

## How it's checked

- The page's own encryption gets all 514 official test messages for the two ways of locking it uses exactly right.
- Rust and Go are both compared with 2,056 official messages. They have to match every byte, not only each other.
- A test flips one bit in every byte of a sealed letter. None of the changed ones open.
- Another test kills the program halfway through and checks that no half-finished result is saved.

```sh
node --test tests/hpke.test.mjs
python -m unittest discover -s tests
```

<details>
<summary>Good to know</summary>

- This is for learning. It hasn't had a security review, so don't use it for real secrets.
- All the keys in the workbench are public test keys.
- Encryption like this hides what's in a message. It doesn't hide who it's for, when it was sent, or how long it is.
- An older app that locks a file with a password is in `legacy/`.

</details>

More: [how it works](docs/ARCHITECTURE.md), [running it](docs/RUNBOOK.md), [what was tested](docs/VALIDATION.md), [sources and licences](docs/PROVENANCE.md).
