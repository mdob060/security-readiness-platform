import pytest

from tests.topology import build_topology


@pytest.fixture
def topo():
    return build_topology(edge_timeout=0.3)


@pytest.fixture
async def client(topo):
    c = await topo.login()
    try:
        yield c
    finally:
        await c.aclose()
