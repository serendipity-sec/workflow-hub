"""Pure context-rule regression cases; no model, network or uploaded code execution."""
import importlib.util
from pathlib import Path
import unittest
import sys

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("native_inspection", Path(__file__).resolve().parents[1] / "tools" / "native-inspection.py")
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


class TechnicalEntityContextTests(unittest.TestCase):
    def recognized(self, text, token, role="instruction_prose"):
        start = text.index(token)
        return helper.technical_context(text, start, start + len(token), {"role": role})

    def test_reviewed_retrieval_product_constructions(self):
        cases = [
            ("The documents are split, embedded, and stored in Pinecone.", "Pinecone"),
            ("The vectors are indexed in Pinecone.", "Pinecone"),
            ("A Gemini-powered retrieval QA chain answers document questions.", "Gemini"),
            ("Match the dimension to the Gemini embedding model.", "Gemini"),
            ("Configure Pinecone API integration.", "Pinecone"),
        ]
        for text, token in cases:
            with self.subTest(text=text):
                self.assertTrue(self.recognized(text, token))

    def test_names_locations_and_ambiguous_prose_remain_candidates(self):
        cases = [
            ("Gemini configured the API.", "Gemini"),
            ("Pinecone is a place in this travel description.", "Pinecone"),
            ("The documents are stored in Pinecone.", "Pinecone"),
            ("Gemini-powered hiking trips start tomorrow.", "Gemini"),
            ("The vectors are stored in Paris.", "Paris"),
            ("John Smith operates the Gemini embedding model.", "John Smith"),
            ("Contact Gemini about the embedding model.", "Gemini"),
            ("Customer records contain Pinecone as the shipping address.", "Pinecone"),
        ]
        for text, token in cases:
            with self.subTest(text=text):
                self.assertFalse(self.recognized(text, token))

    def test_mixed_contact_sentence_is_conservative(self):
        for text in [
            "Contact John Smith to configure Pinecone API integration.",
            "The patient Gemini embedding model was listed in the address field.",
            "The vectors are stored in Pinecone for recipient Jane Doe.",
        ]:
            token = "Gemini" if "Gemini" in text else "Pinecone"
            self.assertFalse(self.recognized(text, token))

    def test_payload_and_unsupported_roles_do_not_inherit_note_exception(self):
        for role in ["data_value", "unknown", "program_literal", "template_text", "schema_key"]:
            self.assertFalse(self.recognized("A Gemini-powered retrieval QA chain.", "Gemini", role))
            self.assertFalse(self.recognized("Embedded vectors are stored in Pinecone.", "Pinecone", role))


if __name__ == "__main__":
    unittest.main()
