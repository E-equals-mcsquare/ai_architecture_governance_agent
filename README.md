# 🧠 AI-Powered AWS Governance Agent (MCP + Claude)

An AI-driven AWS infrastructure governance engine built using:

- Claude Desktop
- Model Context Protocol (MCP)
- Custom AWS inspection servers
- AWS Labs MCP marketplace servers
- Structured governance abstractions

This project allows Claude to inspect real AWS infrastructure and reason about:

- Security posture
- Production readiness
- Misconfigurations
- Scaling risks
- Governance violations

This is not prompt engineering.  
This is AI integrated with live cloud infrastructure.

---

## 🚀 What This Project Does

The system enables Claude to:

- Inspect AWS Lambda configurations
- Evaluate API Gateway exposure and authentication
- Analyze SES production readiness
- Review CloudFormation stacks
- Inspect IAM role risks
- Generate structured governance scores

Example:

> Evaluate the governance posture of my newsletter Lambda.

Claude will:

- Call the relevant MCP tools
- Fetch live AWS configuration
- Generate risk flags
- Provide architectural recommendations

---

## 🏗 High-Level Architecture

![Architecture](Architecture.png)

## 🔹 Why Custom MCP Servers?

AWS Labs do not provide MCP servers for some of the required services such as API Gateway and Simple Email Service (SES).
For Lambda, they do have an MCP server but it exposes raw infrastructure APIs.

This project introduces 3 custom MCP servers for the above services, built using FastMCP that:

- Summarizes infrastructure signals
- Converts raw AWS responses into structured risk indicators
- Improves AI reasoning reliability
- Reduces hallucination risk

---

## 📦 Repository Structure

```bash
mcp_servers/
├── custom_mcps/
│ ├── aws_lambda_mcp_server/
│ ├── aws_api_gateway_mcp_server/
│ └── aws_ses_mcp_server/
│
└── marketplace_mcps/
│ └── config/
│ └── tools/
```

## 🛠 Setup Instructions

### 1️⃣ Clone the Repository and start the custom MCP servers (in 3 separate terminal windows)

```bash
git clone https://github.com/E-equals-mcsquare/ai_architecture_governance_agent.git
cd mcp_servers
python aws_api_gateway_mcp_server/server.py
python aws_lambda_mcp_server/server.py
python aws_ses_mcp_server/server.py
```

### 2️⃣ Create Virtual Environment

```bash

python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

```

### 3️⃣ Configure AWS Credentials

Ensure AWS CLI is configured:

```bash
aws sts get-caller-identity
```

If not:

```bash
aws configure
```

### 4️⃣ Install uv (Required for Marketplace MCPs)

```bash
curl -Ls https://astral.sh/uv/install.sh | sh
```

Verify installation:

```bash
uv --version
```

### 5️⃣ Configure Claude Desktop

Open:

```bash
~/Library/Application Support/Claude/claude_desktop_config.json
```

Add:

```json
{
  "mcpServers": {
    "aws-lambda": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": [
        "/absolute/path/to/mcp_servers/custom_mcps/aws_lambda_mcp_server/server.py"
      ],
      "env": {
        "AWS_PROFILE": "default",
        "AWS_REGION": "us-east-1"
      }
    }
  }
}
```

Restart Claude Desktop after editing.

### 🧪 Example Queries

Inside Claude Desktop, try:

- ```bash
  List my Lambda functions
  ```

- ```bash
  Evaluate governance posture of my API Gateway
  ```

- ```bash
  Check if my SES account is production ready
  ```

- ```bash
  Generate governance score for my stack blog-stack
  ```

- ```bash
  Simulate readiness for 1 million users
  ```

## 🧠 Design Principles

✔ Separation of Concerns

- MCP handles infrastructure retrieval
- Claude handles reasoning

✔ Abstraction Over Raw APIs

- Governance-focused summaries
- Risk flag generation
- Structured output for reliable reasoning

✔ Cross-Service Awareness
True governance spans:

- Compute
- Networking
- Identity
- Messaging
- Monitoring

## 👤 Author

Souvik Majumder
