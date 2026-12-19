import os
from functools import lru_cache
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


@lru_cache(maxsize=1)
def pool(pid):
    # A prefork worker must never use its parent's connections.
    return ConnectionPool(
        kwargs=dict(
            host=os.environ["PGHOST"],
            user="vulngraph",
            dbname="vulngraph",
            password=os.environ["PGPASSWORD"],
            row_factory=dict_row,
            connect_timeout=5,
        ),
        min_size=1,
        max_size=6,
        timeout=10,
        check=ConnectionPool.check_connection,
    )


class Session:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, statement, args=None):
        # All statements are internal SQL with positional parameters.
        return self.connection.execute(statement.replace("?", "%s"), args)
