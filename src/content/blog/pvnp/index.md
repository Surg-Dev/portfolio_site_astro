---
title: "Cryptography (probably) won't fall and P (probably) doesn't equal NP"
description: "A primer on complexity"
date: "2026-11-27"
banner:
  src: ""
  alt: ""
  caption: ''
category: "General"
keywords:
---
<link href="https://cdn.jsdelivr.net/npm/katex@0.16.8/dist/katex.min.css" rel="stylesheet">

There's been quite a bit of chaos(?) in the math/TCS space. AI can solve many open problems, conjectures, and the like without much effort from an individual. At the same time, the frontier labs which work on much stronger models, with much more compute capabilities (read: money) are solving major open problems across our fields.

It's been annoying to see people assuming our entire industry will fall if $P=\NP$ or, more recently, if $P=BQP$. So I provide here a quick primer on what these letters mean and what we've assumed in our world to build safe systems.

## Complexity Classes 

$\P$ - "Polytime": All (decision) problems that can be solved in $\emph{poly}(n)$ time. Notably, this polynomial does not have to be at all reasonable. At large enough scales $O(n^2)$ is already untenable. I shouldn't have to mention that algorithms that are taking $O(n^{1000^{1000}})$ likely aren't going to be implemented on a computer in our lifetimes.

$\NP$ - "Nondeterministic-Polytime": All (decision) problems that can be solved on a nondeterministic turing machine (NTM) in $\emph{poly}(n)$ time. Nondeterministic just means the machine makes guesses and always guesses correctly "in practice". The most notable problem here is 3SAT: I give you a 3CNF boolean formula and you tell me if the boolean formula is satisfiable. An NTM simply guesses the right assignment for each variable. The naive solution for a regular computer is to guess all $2^n$ combinations. 3SAT is considered to be "$\NP$-Hard", which for the purposes of this post, we'll leave to mean that it is representatively one of the hardest problems of this class. There's a stronger statement that 3SAT is "$\NP$-Complete", which is that you can reduce any problem in $\NP$ to 3SAT in polynomial time (i.e. it can act as as simulator to every $\NP$ problem). Of course, by this virtue, one polytime algorithm for 3SAT would imply a polytime algorithm for every problem in $\NP$ (regardless if we knew how to reduce said problems to 3SAT).

OpenAI recently showed that you can shave a polylog factor off of $n$, refuting some open conjectures. This problem is still hard, and it just showed us that it is almost in line with other "hard" problems in NP.

The way most people describe $\NP$ is "easy to verify". That is, if you give me a possible solution to a problem (a certificate), determining whether that solution is correct can be done in polytime. For 3SAT, if I give you an assignment to check, it takes $O(n)$ time to determine if the formula at that assignment is true. By this logic, it's easy to show that $\P \subseteq \NP$, Given a potential solution to a problem in P, solve the problem yourself and check if its the same as the given solution.

$\coNP$ - "Complement-$\NP$": $\NP$ works with decision problems, "Does the SAT formula have a satisfying assignment", "Does this graph have a clique of size $k$". Taking the complement of these questions are sometimes "harder": "Is this SAT formula unsatisfiable?". The problem arises when trying to argue about certificates for $\coNP$ problems. What is the proof certificate for UNSAT? Instead of showing that one assignment is true, you now have to show that every assignment is false. We conjecture that $\NP \neq \coNP$, since them being equal would collapse the Polynomial Hierarchy ($\PH$).

$\ZPP, \RP, \coRP,\BPP$ - Randomization classes: We have found a collection of randomized algorithms that provably defeat deterministic ones, but a lot of effort is then spent to show that the randomization isn't required (derandomization). Granted, because of the power we can observe, we don't know whether any of these classes are equal to $\P$, because they clearly do "something else". $\ZPP$ is the class of algorithms that always returns an answer in polynomial *expected* time. $RP$ returns no if the answer is no always, but yes if the answer is yes with probability 1/2. $\coRP$ is the reverse of this. $\BPP$ relaxes this and states that if the correct answer is yes, it is more likely (e.g. $p\geq2/3$) it returns yes, and less likely to return no ($p<1/3$). $\RP, \coRP, \BPP$ are all polynomial time deterministically.

$\BQP$ - "✨Quantum✨ Bounded-Error Polytime": This argues that a quantum circuit that solves a problem with the same conditions as $\BPP$. If we showed that $\P\neq \BQP$ then this would be a case of quantum supremacy.

## Problems we care about

We built several cryptography systems based on problems that are seemingly hard to find answers for but easy to verify if you have the right answer. Consider factoring: I give you an integer $N$ and I want you to find the prime factors. It's easy to show that this is in $\coNP \cap \NP$. If I want to see if there is a prime factor of $N$ less than $k$, the certificate is the same for both $\coNP$ and $\NP$: the prime factorization. If theres no prime $d$ such that $d<k$, you can verify it easily. At the same time, we haven't found an algorithm for factoring that is polynomial in the number of bits required to represent $\P$. At the same time, we have no evidence that this problem is $\NP$-Hard, placing it in this limbo state.

RSA cryptography is based on given a large number that is factored by two very large primes. Certainly, because finding factors is as hard as $O(\sqrt{N})$ naively, it was a relatively safe cryptosystem for large enough keys, though it has been surpassed by more advanced systems like ECC and more.

The reason being, of course, among the other problems RSA has: Shor's Algorithm. Shor's algorithm is a quantum algorithm to produce factors in polynomial time. By the virtue of this, it places Factoring in $\BQP$ as well. I should note that Factoring is (probably) not $\BQP$-complete, and putting Factoring in $\P$ does not mean $\P=\BQP$ at this time.

Outside of cryptography, we have plenty of problems in science that are $\NP$-Hard. The wire routing and layout problems of chip design (VLSI) is provably $\NP$-Hard. That hasn't stopped us from building a large library of heuristics to solve this problem to make the chips on the device you are reading this blog on right now.

## AI is clever but the universe is dumb.

This leads to the following kerfuffle I have about the recent rumors. Suppose AI finds a solution that factoring is in $\P$. We can make all the scare claims that there are now major cryptography vulnerabilities for anyone still using RSA (and there's been some recent results on subexponential discrete log, but I digress). The problem is, the odds are that the algorithms that are made are so virtually impractical, no supercomputer could utilize the results effectively to cause damage.

Likewise, I think the rumors that factoring is in $\P$ led to the more unbelievable rumor that $\P=\BQP$. It would be funny, to me, to state that there is no supremacy of quantum computing. However, we know that $\P \subseteq \ZPP \subseteq \RP \subseteq \BPP \subseteq \BQP$ (not known if any are strict). To say that all of these classes are now equal (including $\coRP$) comes with a more serious statement: All forms of randomization can be achieved with some deterministic polynomial algorithm. On paper, this sounds nice, but in practice, I think this means that if you have some randomized algorithm that runs in $O(T(n))$, then you can always deterministically get the same result in $O(T(n)+ n^c)$ for some unreasonably large $c$. To show that $c$ is quite small would be a very surprising result.

Also, there's been a lot of hype that maybe $\P=\NP$. Knuth is known for saying that it could be possible that $\P=\NP$ but all of the previously $\NP$-hard problems are just massively intractable (i.e. $n^c$ for $c > 1000^{1000^{1000}}$). My bet for these kinds of results is to always bet on the boring situation. That is, it's probably the case $\P\neq \NP$, since the opposite would upheave many thoughts about interactive proof systems, the $\PH$, and more. That, and the recent matmul result from OpenAI included some circuit lower bounds which tends on the way of being a viable path for $\P\neq \NP$.

## Finally, follow the money.

If you've worked in security, then you know that state-actors have far more sophisticated exploits to use other than cryptography bugs. They pay for these exploits to be developed and use them in situation. Showing that RSA is theoretically weak probably won't move the needle to what can currently be done.

We recently got proofs to GRH, matmul, 3SUM, SETH/ETH refutation, etc. These were developed with millions of dollars of effort. Either through compute or hiring experts (like Levant) to utilize massive compute to their benefit. Some may ask why couldn't mathematicians solve this before if everything was there. We are all humans with finite time, and importantly, finite money. I have faith in human effort that if you were to fund 200 people to work on the RH you could get it done. However, it's far more lucrative to state that with 1 expert and an LLM, that *our* LLM is sufficiently capable to help that expert solve RH, or even better, work independently to solve other major conjectures.

If solving $\P=\NP$ was financially lucrative, we would've seen every company under the sun try to work towards a general goal of achieving it. It's not lucrative to go out of our way to *prove* that $\P\neq \NP$, since that's already the assumption. Instead, **b**illions of dollars goes into building heuristics to solve hard problems efficiently and "good-enough". Chip design is a multi-trillion dollar industry. Biotech is a multi-trillion dollar industry. All these fields encounter hard computation problems, but it's far more lucrative to design heuristics than go for the mathematical proof. Why? Because it's clear that in the positive, the algorithm produced would be so far from practicality that it would be useless, and we already assumed that it is in the negative.

I have a hard time believing in these frontier labs are working towards good AI alignment. If they are being cagey about results that could be damaging to cryptography, I fear it's out of avoiding a PR nightmare than actually caring about providing ways to improve our lives. At the same time I feel like this race to solve major open problems is only ever to be used as a capability showcase, rather than to benefit the communities they are "helping". I hope to be proven wrong, though AI companies past interfacing with the security communities is not a good indicator that the same will follow for mathematics.