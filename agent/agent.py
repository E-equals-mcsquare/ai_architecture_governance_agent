import asyncio
from langchain_openai import ChatOpenAI
from langchain.agents import create_openai_tools_agent, AgentExecutor
from langchain.prompts import ChatPromptTemplate
from langchain_mcp_adapters.client import MultiServerMCPClient


# ============================================================
# CONFIGURE LLM
# ============================================================

llm = ChatOpenAI(
    model="gpt-4o-mini",  # or gpt-4o / claude / etc.
    temperature=0,
)

# ============================================================
# CONNECT TO MCP SERVER
# ============================================================

async def create_agent():
    # Connect to your local MCP server via stdio
    mcp_client = MultiServerMCPClient(
        {
            "aws_governance": {
                "command": "python",
                "args": ["aws_governance_mcp.py"],  # path to your MCP file
                "transport": "stdio",
            }
        }
    )

    tools = await mcp_client.get_tools()

    # ============================================================
    # PROMPT DESIGN (IMPORTANT FOR GOVERNANCE AGENT)
    # ============================================================

    system_prompt = """You are an AWS Architecture Governance Agent.

Your job:
- Analyze AWS infrastructure posture
- Detect security risks
- Evaluate production readiness
- Provide structured risk explanations

Always:
- Use tools when infrastructure data is required
- Explain reasoning clearly
- Provide risk flags when relevant
- Provide final structured conclusion
"""

    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", system_prompt),
            ("human", "{input}"),
            ("placeholder", "{agent_scratchpad}"),
        ]
    )

    agent = create_openai_tools_agent(
        llm=llm,
        tools=tools,
        prompt=prompt,
    )

    agent_executor = AgentExecutor(
        agent=agent,
        tools=tools,
        verbose=True,
    )

    return agent_executor


# ============================================================
# RUN LOOP
# ============================================================

async def main():
    agent = await create_agent()

    print("AWS Governance Agent Ready 🚀")
    print("Type 'exit' to quit.\n")

    while True:
        user_input = input("You: ")

        if user_input.lower() == "exit":
            break

        response = await agent.ainvoke({"input": user_input})
        print("\nAgent:\n", response["output"])
        print("-" * 60)


if __name__ == "__main__":
    asyncio.run(main())
