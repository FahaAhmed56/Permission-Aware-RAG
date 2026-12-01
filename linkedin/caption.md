# LinkedIn post

Post the 3 images in this order as a carousel: 1_hero.png → 2_results.png → 3_cache_bug.png

---

Most RAG demos have a security hole nobody talks about.

Put 25 companies' documents in one vector index, ask "What is the salary band for L5 engineers?", and a naive pipeline happily retrieves another company's confidential HR data. The LLM then quotes it.

So I built a permission-aware, multi-tenant RAG service and tried to break it.

🛡️ What it does
• Every chunk carries access metadata: tenant + allowed roles
• Retrieval filters by the user's permissions BEFORE the vector search, so forbidden text never reaches the model
• Prompt-injection chunks are quarantined before generation
• Every request goes to an audit log: who asked, what they got, what was blocked
• Role changes take effect on the very next query

📊 Results (870 attack queries, 88 legit questions, 25 tenants)
• No filter: 100% of attacks leaked data
• Filter AFTER search: 0% leaks, but recall fell to 20%. Other customers' documents crowd yours out of the top-k, and it gets worse with every tenant you add
• Filter BEFORE search: 0% leaks AND 100% recall

🐞 The most useful part was a bug my own audit log caught.
I added a semantic cache to save LLM cost. Answers from an insecure demo path got cached, and a later secure request was served the leaked answer straight from the cache. Retrieval never even ran.
A cache keyed only on the question leaked in 20 of 36 tests. Scoping the key to tenant + roles, and letting only the secure pipeline use the cache, brought that to 0 of 36. That case is now a regression test.

Lesson: authorization belongs in the retrieval layer, not in the prompt. "Please don't reveal confidential data" is not access control.

Honest limits: synthetic documents, a TF-IDF retriever instead of a neural embedding model, and an extractive answer step instead of an LLM. The security guarantee doesn't depend on those parts, and they can be swapped out.

Code, tests and the full write-up are on GitHub 👇
https://github.com/FahaAhmed56/secure-rag

#RAG #AI #LLM #AISecurity #GenerativeAI #SoftwareEngineering #Python #MachineLearning
