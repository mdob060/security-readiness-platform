import pytest

from tests.topology import build_topology


@pytest.fixture
def topo():
    return build_topology(edge_timeout=0.3)


@pytest.fixture
async def client(topo):
    async with topo.client() as c:
        yield c
