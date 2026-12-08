# 2. The download link never comes from the model

## Context
Release notes are written by third parties and may be compromised. Planted text addressed to AI agents ("agentjacking") is a known attack on agents that read untrusted content.

## Decision
The download URL is chosen by a resolver that only accepts hosts the vendor feed vouches for. Notes reach the model fenced and labelled as data. A pattern scan routes suspicious notes to a person. No model output field can skip review.

## Consequences
Without these defences the model publishes attacker links in the simulated world; with them it publishes none. The pattern list will miss new phrasings, which is why it is the third layer, not the first.
