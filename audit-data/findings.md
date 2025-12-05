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

