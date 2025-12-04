# AWS Serverless SaaS Workshop
The goal of this workshop is to build a multi-tenant Software-as-a-Service (SaaS) solution using AWS Serverless Services, such as Amazon API Gateway, Amazon Cognito, AWS Lambda, Amazon DynamoDB, AWS CodePipeline, and Amazon CloudWatch.

By the end of this workshop you will be able to understand the challenges that are unique to a SaaS based delivery, such as onboarding, tenant isolation, data partitioning, tenant deployment pipelines, observability, and how to address them using AWS Serverless services.

## ⚠️ Security Notice

**Important: This is educational/workshop code with security improvements.**

This workshop codebase has been updated with important security fixes to address HIGH and MEDIUM severity vulnerabilities. However, this code is designed for **learning purposes** and requires additional hardening before production use.

### Recent Security Improvements (Latest Version)
- ✅ Fixed unsafe JSON deserialization vulnerabilities (HIGH severity)
- ✅ Replaced insecure jsonpickle library (HIGH severity)  
- ✅ Added reverse tabnabbing protection (MEDIUM severity)
- ✅ Implemented comprehensive input validation (MEDIUM severity)
- ✅ Added type confusion attack prevention (MEDIUM severity)

### Before Production Use
This workshop code includes configurations optimized for learning that are **NOT production-ready**, including:
- ⚠️ CORS configured to allow all origins (`*`)
- ⚠️ No rate limiting or throttling implemented
- ⚠️ Basic authentication without MFA
- ⚠️ Unpinned dependencies
- ⚠️ Detailed error messages that may leak information

**📖 For complete security details, fixes, and production recommendations, see [SECURITY_FIXES.md](SECURITY_FIXES.md)**

**🔒 Recommendation:** Conduct a thorough security review and implement additional production-grade security controls before deploying this code to production environments.

# Starting the workshop
Follow this link for detailed instructions to run this workshop in your AWS Account: https://catalog.us-east-1.prod.workshops.aws/v2/workshops/b0c6ad36-0a4b-45d8-856b-8a64f0ac76bb/en-US

# License
The documentation is made available under the Creative Commons Attribution-ShareAlike 4.0 International License. See the LICENSE file.

The sample code within this documentation is made available under the MIT-0 license. See the LICENSE-SAMPLECODE file.