---
title: Protocol Audit Report
author: Sonnie Sparks 
date: Dec 4, 2025
header-includes:
  - \usepackage{titling}
  - \usepackage{graphicx}
---

\begin{titlepage}
    \centering
    \begin{figure}[h]
        \centering
        \includegraphics[width=0.5\textwidth]{sonnies_logo.pdf} 
    \end{figure}
    \vspace*{2cm}
    {\Huge\bfseries Protocol Audit Report\par}
    \vspace{1cm}
    {\Large Version 1.0\par}
    \vspace{2cm}
    {\Large\itshape SonnieSparks\par}
    \vfill
    {\large \today\par}
\end{titlepage}

\maketitle

<!-- Your report starts here! -->

Prepared by: [Sonnie Sparks](https://github.com/sparkssonnie-debug)
Lead Security Researcher: 
- Sonnie Sparks 

# Table of Contents
- [Table of Contents](#table-of-contents)
- [Protocol Summary](#protocol-summary)
- [Disclaimer](#disclaimer)
- [Risk Classification](#risk-classification)
- [Audit Details](#audit-details)
  - [Scope](#scope)
  - [Roles](#roles)
- [Executive Summary](#executive-summary)
  - [Issues found](#issues-found)
- [Findings](#findings)
  - [High](#high)
    - [\[H-1\] Storing the password on chain makes it visible to anyone](#h-1-storing-the-password-on-chain-makes-it-visible-to-anyone)
    - [\[H-2\] `PasswordStore::setPassword` has no access controls meaning a non-owner can set \& change the password](#h-2-passwordstoresetpassword-has-no-access-controls-meaning-a-non-owner-can-set--change-the-password)
  - [Informational](#informational)
    - [\[I-1\] `PasswordStore::getPassword` natspec declares a parameter that doesn't exist](#i-1-passwordstoregetpassword-natspec-declares-a-parameter-that-doesnt-exist)

# Protocol Summary

The PasswordStore protocol helps users store & retrieve a password. It is designed to be used by one person such that only the owner of this smart contract can set the password & retrieve it. It's also not designed to be used by multiple people. 

# Disclaimer

SONNIE SPARKS makes all effort to find as many vulnerabilities in the code in the given time period, but holds no responsibilities for the findings provided in this document. A security audit by the team is not an endorsement of the underlying business or product. The audit was time-boxed and the review of the code was solely on the security aspects of the Solidity implementation of the contracts.

# Risk Classification

|            |        | Impact |        |     |
| ---------- | ------ | ------ | ------ | --- |
|            |        | High   | Medium | Low |
|            | High   | H      | H/M    | M   |
| Likelihood | Medium | H/M    | M      | M/L |
|            | Low    | M      | M/L    | L   |

We use the [CodeHawks](https://docs.codehawks.com/hawks-auditors/how-to-evaluate-a-finding-severity) severity matrix to determine severity. See the documentation for more details.

# Audit Details 

**The findings in this document corespond to the following commit hash:**
```
7d55682ddc4301a7b13ae9413095feffd9924566
```

## Scope 

```
./src/
#-- PasswordStore.sol
``` 

## Roles

- Owner: The user who can set the password and read the password.
- Outsides: No one else should be able to set or read the password.

# Executive Summary
## Issues found

| Severity          | Number of issues found |
| ----------------- | ---------------------- |
| High              | 2                      |
| Medium            | 0                      |
| Low               | 1                      |
| Info              | 1                      |
| Gas Optimizations | 0                      |
| Total             | 0                      |

# Findings
## High
### [H-1] Storing the password on chain makes it visible to anyone

**Description:** All the data stored on chain is visible to anyone even if its private coz someone can read that data directly off the blockchain. This also applies to your `PasswordStore::s_password` variable that is meant to only be accessed through your `PasswordStore::getPassword` function. 

We show an example of someone reading the data off chain below.

**Impact:** Anyone will be able to read the users password making it a huge security risk for that user storing their password using your protocal.

**Proof of Concept:** 
Below is a test case showing anyone can read your password directly from the blockchain. 

1. Run an anvil local chain. 

```bash 
make anvil 
```

2. Deploy the contract on chain 
   
```bash 
make depoly 
```

3. Run the storage tool 

The 0x5f...aa3 is the contract address & 1 is the storage slot index of `PasswordStore::s_password` variable.

```bash 
cast storage 0x5FbDB2315678afecb367f032d93F642f64180aa3 1 --rpc-url http://127.0.0.1:8545 
``` 
You'll get an output like this 
```
0x6d7950617373776f726400000000000000000000000000000000000000000014
``` 

4. Parse that hex into a string 

```bash 
cast parse-bytes32-string 0x6d7950617373776f726400000000000000000000000000000000000000000014 
``` 
You'll get an output like this 
``` 
myPassword
``` 

**Recommended Mitigation:** 

Instead of storing the plaintext password or even its hash on-chain, implement a commit–reveal pattern.
In this approach, users store only a salted hash commitment on-chain, while the actual password and salt remain off-chain.
When password verification is needed, the user submits the password and salt temporarily, and the contract compares the hash of these inputs to the stored commitment.
No secret information is ever stored on-chain, preventing attackers from reading or brute‑forcing sensitive data from storage.


### [H-2] `PasswordStore::setPassword` has no access controls meaning a non-owner can set & change the password

**Description:** The `PasswordStore::setPassword` function is set to be an external function, however the purpose of the smart contract and function's natspec indicate that `This function allows only the owner to set a new password`. 

```solidity 
 function setPassword(string memory newPassword) external {
@>    //@audit there are no access controls
        s_password = newPassword;
        emit SetNetPassword();
    }
```

**Impact:** Anyone can set/change the stored password, severely breaking the contract's intended functionality.

**Proof of Concept:** Add the following to `PasswordStore.t.sol` and you'll see the test passes

```solidity
function test_anyone_can_set_password(address randomAddress) public {
        vm.assume(owner != randomAddress);
        vm.startPrank(randomAddress);
        string memory expectedPassword = "hackedPassword";
        passwordStore.setPassword(expectedPassword);
        vm.stopPrank();

        vm.startPrank(owner);
        string memory actualPassword = passwordStore.getPassword();
        assertEq(actualPassword, expectedPassword);
    }
``` 

**Recommended Mitigation:** Add an access control conditional to the fuction or make an onlyOwner modifier to help with yout access controls. 
```solidity 
if (msg.sender != s_owner) {
            revert PasswordStore__NotOwner();
        }
``` 

Or 

```solidity 
modifier onlyOwner() {
     if (msg.sender != s_owner) revert PasswordStore__NotOwner();
    _;
    }
``` 
then 

```solidity
function setPassword(string memory newPassword) external onlyOwner{
        s_password = newPassword;
        emit SetNetPassword();
    }
``` 


## Informational
### [I-1] `PasswordStore::getPassword` natspec declares a parameter that doesn't exist

**Description:** 
```solidity
/*
 * @notice This allows only the owner to retrieve the password.
@> * @param newPassword The new password to set.
 */
function getPassword() external view returns (string memory) {}
``` 

The `PasswordStore::getPassword` function signature is `getPassword()` while the natspec says it should be `getPassword(string)`.

**Impact:** The natspec is incorrect 

**Recommended Mitigation:** Get rid of that line to fix the documentation. 

```diff 
-   * @param newPassword The new password to set.
```
 