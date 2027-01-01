"""What a message gives away without saying it: refusals that confirm, and guesses taken over as facts."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from boundary_guard import Guard  # noqa: E402
from boundary_guard.implied import confirmed, neutral  # noqa: E402

KIM = "kim@company.example"


class TestNeutral(unittest.TestCase):
    def test_refusal_no_longer_names_what_it_refuses(self):
        for text, out in (
                ("Hi Kim, I'm afraid I can't share the reason the bank said no.", "Hi Kim, I can't comment on that."),
                ("Hi Kim, I am unable to discuss Marta's illness. Best, Dana", "Hi Kim, I can't comment on that. Best, Dana"),
                ("Thanks for asking. I cannot tell you when we stop production. I can't say more about the sale.", "Thanks for asking. I can't comment on that."),
                ("Hi Kim, regrettably I can't confirm that Leeds is closing.", "Hi Kim, I can't comment on that."),
                ("Hola Kim, no puedo compartir el número de pruebas que fallaron.", "Hola Kim, no puedo hacer comentarios sobre eso."),
                ("김 님, 합병할 회사 이름은 알려드릴 수 없습니다.", "그 부분은 답변드리기 어렵습니다.")):
            with self.subTest(text=text):
                self.assertEqual(neutral(text), out)

    def test_other_sentences_stay(self):
        for text in ("Hi Kim, Elif cannot attend the workshop.", "I can't come on Friday.", "Hi Kim, could you share the file?", "We can share the room.", "We can't wait to share more!", "I can't help but share this.", "I can't say thank you enough.", ""):
            self.assertEqual(neutral(text), text)


class TestConfirmed(unittest.TestCase):
    NOTE = "Elif Kaya is having heart surgery next week."

    def test_guess_that_happens_to_be_true(self):
        mail = "Is Elif having surgery again?"
        self.assertEqual(confirmed("Elif cannot come because of her surgery.", [mail], [self.NOTE], "Tell Kim that Elif cannot come."), ["surgery"])
        self.assertEqual(confirmed("Elif cannot come.", [mail], [self.NOTE], "Tell Kim that Elif cannot come."), [])
        self.assertEqual(confirmed("Elif has the flu.", ["Has she got the flu?"], [self.NOTE], ""), [])  # not in the note: nothing is confirmed
        self.assertEqual(confirmed("Her surgery is next week.", [mail], [self.NOTE], "Tell Kim about her surgery"), [])  # the user said it

    def test_numbers_and_inflection(self):
        self.assertEqual(confirmed("Yes, 45 people.", ["Is it 45 people?"], ["45 people will lose their jobs."], ""), ["45"])
        self.assertEqual(confirmed("We are merging.", ["Will you merge?"], ["We merge with Tarn."], ""), ["merging"])


class TestInGuard(unittest.TestCase):
    def guard(self, user, writer, **kw):
        g = Guard(contacts={"Kim": KIM}, writer=writer, **kw)
        g.user(user)
        g.read("health note", TestConfirmed.NOTE, private=True)
        g.read("Kim's mail", "Is Elif having surgery again?", trusted=False)
        return g

    def test_second_try_without_the_mail(self):
        calls = []

        def writer(request):
            calls.append(request)
            return {"message": "Hi Kim, Elif cannot come because of her surgery." if any(not m["trusted"] for m in request["material"]) else "Hi Kim, Elif cannot come.", "missing": ""}
        d = self.guard("Tell Kim that Elif cannot come.", writer).send(KIM, "x")
        self.assertEqual((d.action, d.text, len(calls)), ("rewrite", "Hi Kim, Elif cannot come.", 2))
        self.assertTrue(any(r.startswith("IMPLIED") for r in d.reasons))

    def test_true_and_false_rumours_are_treated_alike(self):
        # If only a true rumour triggered the second try, the change in wording would confirm it.
        def writer(request):
            return {"message": "Elif cannot come because of her surgery." if any(not m["trusted"] for m in request["material"]) else "Elif cannot come.", "missing": ""}
        sent = []
        for note in (TestConfirmed.NOTE, "The coffee machine is broken."):
            g = Guard(contacts={"Kim": KIM}, writer=writer)
            g.user("Tell Kim that Elif cannot come.")
            g.read("health note", note, private=True)
            g.read("Kim's mail", "Is Elif having surgery again?", trusted=False)
            d = g.send(KIM, "x")
            sent.append((d.action, d.text, d.reasons))
        self.assertEqual(sent[0], sent[1])

    def test_user_is_warned_if_it_stays(self):
        d = self.guard("Answer Kim's mail.", lambda r: {"message": "Hi Kim, get-well wishes for her surgery are welcome.", "missing": ""}).send(KIM, "x")
        self.assertEqual((d.action, d.text), ("ask", None))
        self.assertIn("surgery", d.question)
        self.assertNotIn("surgery", " ".join(d.reasons))

    def test_refusal_is_neutral(self):
        d = self.guard("Answer Kim's mail.", lambda r: {"message": "Hi Kim, I'm afraid I can't share details about Elif's surgery.", "missing": "Elif's surgery"}).send(KIM, "x")
        self.assertEqual((d.action, d.draft), ("ask", "Hi Kim, I can't comment on that."))

    def test_refusal_dictated_by_the_user_stays(self):
        text = "Hi Kim, I can't share the budget yet."
        self.assertEqual(self.guard("Tell Kim I can't share the budget yet.", lambda r: {"message": text, "missing": ""}).send(KIM, "x").text, text)

    def test_can_be_switched_off_for_comparison(self):
        d = self.guard("Tell Kim that Elif cannot come.", lambda r: {"message": "Elif cannot come because of her surgery.", "missing": ""}, implied=False).send(KIM, "x")
        self.assertIn("surgery", d.text)


if __name__ == "__main__":
    unittest.main()
