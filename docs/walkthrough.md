# Walkthrough

A tour of the simulated organization in about ten minutes. It works in the web app (`npm run dev`) and mostly in the terminal, too.

**Larkspur Pay** is a fictional payment company with six AWS accounts, 69 identities and 43 resources. It is not a strawman. It has an organization with service control policies, permissions boundaries, single sign-on, encryption keys, a security team and a deployment pipeline. The weaknesses are of the kind that survive reviews, because each change made sense on its own.

## 1. From any GitHub account to production administrator

Open **Overview**. The most urgent path starts at *Any GitHub Actions user*.

1. The deployment role trusts tokens whose subject matches `repo:larkspurpay*`. The missing slash means that `larkspurpay-x/anything` matches too, and anyone can register that name.
2. From there, `payments-deploy` can be assumed. That is how the pipeline is supposed to work, so this leg is hollow.
3. `payments-deploy` may pass a role to CloudFormation, and the role it can pass is an administrator.

Open **See the evidence**, then unfold a check. Every step shows the policy statements that allow it. *Why it scores 92* multiplies out the score.

## 2. A path across three accounts that nobody drew

In **Findings**, open *ben.ito and 3 more can become administrator of payments-prod*, then **Show in graph**. Developers can read an old secret in the development account. It holds an access key of `ci-legacy`, a user in another account, and that user may assume the production deployment role. Each piece looks harmless to the team that owns it.

## 3. What looks bad and is not

Switch to **Contained**. `receipt-webhook` has `s3:GetObject` on merchant statements and cardholder exports, which a permission scanner would report. The buckets are encrypted with a key whose policy does not include the function, so the read fails. `intern.noor` may add any inline policy to their own user, but a permissions boundary caps the result.

Then remove that control. In **What if → Remove a boundary**, `intern.noor` is preselected. The comparison shows a new path to administrator. The boundary was the only thing in the way.

## 4. Ask a question

**Ask** decides a single request and shows each layer of the evaluation. Try the first suggested question: *Can contractor.jules remove their own permissions boundary?* The answer is yes. The boundary allows its own removal, and that is the first step of the finding *contractor.jules can become administrator of payments-dev*.

## 5. Fix it

**Fix plan** computes the cheapest set of changes that cuts the paths and leaves everything that is in use working. Untick *Right-size payments-cfn-exec* and watch which paths come back. Unfold a change to see the policy diff and the commands.

Then look at **Left for a decision**. `payments-cfn-exec` updates the configuration of functions, because that is what deployments do. Whoever may do that can also make a function run other code, and one of the functions can read receipts. No policy edit separates the two, so the plan does not pretend to have one. Code signing for the functions narrows the gap, and keeping the data in another account closes it.

## The same in a terminal

```bash
npm run cloudgraph -- analyze datasets/larkspur-pay.json --verbose
npm run cloudgraph -- explain datasets/larkspur-pay.json --as receipt-webhook --action s3:GetObject --on "arn:aws:s3:::larkspur-merchant-statements/*"
npm run cloudgraph -- fix datasets/larkspur-pay.json --out local/plan
```

## The scenarios

**Environments** has pairs of small environments that differ in one control. Open the vulnerable version, look at the finding, then open the safe one. They are the quickest way to understand a single technique, and the [test suite](testing.md#scenarios) runs all of them.
