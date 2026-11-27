"""BLS12-381 G1 operations over pyblst."""

from pyblst import BlstP1Element

SCALAR_ORDER = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001


class ZR(int):
    """Scalars reduced modulo the prime order of G1."""

    def __new__(cls, value):
        return super().__new__(cls, int(value) % SCALAR_ORDER)

    def __add__(self, other):
        return ZR(int(self) + int(other))

    def __sub__(self, other):
        return ZR(int(self) - int(other))

    def __mul__(self, other):
        return ZR(int(self) * int(other))

    def __truediv__(self, other):
        return ZR(int(self) * pow(int(other), -1, SCALAR_ORDER))


class G1:
    """Expose the prototype's multiplicative notation over blst point addition."""

    def __init__(self, point=None):
        self.point = BlstP1Element() if point is None else point

    @classmethod
    def identity(cls):
        return cls()

    @classmethod
    def hash(cls, message):
        domain = b"COMMITTEE_BLS12381G1_XMD:SHA-256_SSWU_RO_V1"
        return cls(BlstP1Element.hash_to_group(message, domain))

    def __getstate__(self):
        return self.point.compress()

    def __setstate__(self, value):
        self.point = BlstP1Element.uncompress(value)

    def __mul__(self, other):
        return G1(self.point + other.point)

    def __pow__(self, scalar):
        return G1(self.point.scalar_mul(int(scalar)))

    def __eq__(self, other):
        if not isinstance(other, G1):
            return NotImplemented
        return self.point == other.point
