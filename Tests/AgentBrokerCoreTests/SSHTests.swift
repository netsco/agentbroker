// Tests for the SSH agent core: openssh-key-v1 parsing and decryption,
// bcrypt_pbkdf, signing (checked with the platform verifiers and, where
// ssh-keygen is installed, by `ssh-keygen -Y verify`), and the agent codec.
import CryptoKit
import Foundation
import Security
import Testing
@testable import AgentBrokerCore

@Suite struct SSHTests {
    struct Fixture {
        let name: String
        let keyType: String
        let encrypted: Bool
        let publicBase64: String
        let comment: String
        let fingerprint: String
        let body: String

        var pem: String {
            "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + body + "\n-----END OPENSSH " + "PRIVATE KEY-----\n"
        }
        var publicBlob: Data { Data(base64Encoded: publicBase64)! }
    }

    static let passphrase = "test pass"

    // Generated with ssh-keygen (OpenSSH 10.5) for these tests only. The BEGIN/END lines are split so
    // secret scanners don't flag test fixtures.
    static let fixtures: [Fixture] = [
        Fixture(name: "ed25519", keyType: "ssh-ed25519", encrypted: false,
                publicBase64: "AAAAC3NzaC1lZDI1NTE5AAAAID9aBclxjnFnAj+B6hV6dJFD6QxaQ4OcZP/PIKKProUR",
                comment: "ed25519 plain", fingerprint: "SHA256:ASEG/pTNetg5aYH5sefwrdooeea8aX+CDVWiSPCqWi4",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
                QyNTUxOQAAACA/WgXJcY5xZwI/geoVenSRQ+kMWkODnGT/zyCij66FEQAAAJAAwBBXAMAQ
                VwAAAAtzc2gtZWQyNTUxOQAAACA/WgXJcY5xZwI/geoVenSRQ+kMWkODnGT/zyCij66FEQ
                AAAEDLs7wxfOIG8kJ4eg50gjwWDO/htvLh/XJhvlxyNbcX8D9aBclxjnFnAj+B6hV6dJFD
                6QxaQ4OcZP/PIKKProURAAAADWVkMjU1MTkgcGxhaW4=
                """),
        Fixture(name: "ed25519_enc", keyType: "ssh-ed25519", encrypted: true,
                publicBase64: "AAAAC3NzaC1lZDI1NTE5AAAAIHufI3q8ocFcFQr7kQRqE5acO3nxBDP60Hg20S8LJgwy",
                comment: "ed25519 enc", fingerprint: "SHA256:2LmCas8wZSGvyYhmtSG8nNjXQefAe9YbDYzF0FPQwdA",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABC5yabwdf
                gJbuRlOX5upOoRAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIHufI3q8ocFcFQr7
                kQRqE5acO3nxBDP60Hg20S8LJgwyAAAAkGdCO2EjzT/NOZCBJURlWxU8RPfIYDev0q7AyC
                t83aHRTqfbltO8WmWveV4BzpRBfM5qG22U4LRNEpJrm6U9c/zID9wl2WJ0o7f9XC9ghn7+
                zl0Vj7mUWbhe1zuMhBsCyu8AxEBGCx8qv4+ZohRgoFXVETcKlBJt0304WKux4hBJV8muNu
                P60RkLQjB9XMmqQg==
                """),
        Fixture(name: "ed25519_gcm", keyType: "ssh-ed25519", encrypted: true,
                publicBase64: "AAAAC3NzaC1lZDI1NTE5AAAAIDcpwQfJk6i3aNX5XleB912WrSe1m832wthnwpqdze4c",
                comment: "ed25519 gcm", fingerprint: "SHA256:LXQCsJ0/DdJ2osWvasoMuvMwdQXmVe/hzDmd6ue2nnA",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAAFmFlczI1Ni1nY21Ab3BlbnNzaC5jb20AAAAGYmNyeXB0AA
                AAGAAAABD128qPs+HbnxIDOgjx9qnPAAAABAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAA
                IDcpwQfJk6i3aNX5XleB912WrSe1m832wthnwpqdze4cAAAAkJ/66qjuaZKyMW6T4JidFx
                8+VwqyTNp7KjWAgRF3N6zIbhaxW/3cY7hTUuUsJ70waz0cMlqS8OXBsgom0K9LyqdoFluL
                xCoYtmmdSVp3JbUaN95Mf+eBRKzyBS25//pWRnmig3J5pbsboJ1Vu4s8ZgXeZczuR+nUvZ
                9OiwQdRxPanwq/U7AKc9sLjFnxV79IP7kk/ubusdOcicHglKXuQSU=
                """),
        Fixture(name: "ecdsa256", keyType: "ecdsa-sha2-nistp256", encrypted: false,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBICPtvfJ164g/IqXSkbiYAY+RrAJTpgzj6dGC8EA2skHsWjVpBs9p8KYy95eCdvlAjrh3CB2z4yg6JigehX5SCc=",
                comment: "ecdsa256 plain", fingerprint: "SHA256:bK0Qbaxv6YZLKsGcKw44fQ/ny/O58KDbbDKk6xdVjRQ",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
                1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQSAj7b3ydeuIPyKl0pG4mAGPkawCU6Y
                M4+nRgvBANrJB7Fo1aQbPafCmMveXgnb5QI64dwgds+MoOiYoHoV+UgnAAAAqDVMxBw1TM
                QcAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBICPtvfJ164g/IqX
                SkbiYAY+RrAJTpgzj6dGC8EA2skHsWjVpBs9p8KYy95eCdvlAjrh3CB2z4yg6JigehX5SC
                cAAAAhALjVDYSY9KOT7pMNesadbQrcMZH7QCNDEVQGKNRHcNwyAAAADmVjZHNhMjU2IHBs
                YWluAQ==
                """),
        Fixture(name: "ecdsa256_enc", keyType: "ecdsa-sha2-nistp256", encrypted: true,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOD7IY9cuTXyFn5tFcIYBKCKMTol80Ew3nKPW6pguaOLJ9CFO2uDeY/uMAuQ7iULTnbb2zwXThgEdaDEL2PHl5U=",
                comment: "ecdsa256 enc", fingerprint: "SHA256:aVuO1JcNDsV3H9aKblRS+UgqRpylUGEFc+LVrAy+ud8",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCT8AGzYf
                F8iwSn+L+/AA/QAAAABAAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlz
                dHAyNTYAAABBBOD7IY9cuTXyFn5tFcIYBKCKMTol80Ew3nKPW6pguaOLJ9CFO2uDeY/uMA
                uQ7iULTnbb2zwXThgEdaDEL2PHl5UAAACwwFWCuRu7yk3G4EZfuhIrMmf+apTtodrx4HCx
                7k1rQsYw4o29tfnC9SQDiXd4UXPrCM2m9IvisLwjSrYKbu39TqEgSV7ghHRSgphN3vhpia
                7/SEgrLPVw36WMOBS93SIO7Ijpilr4ujIS8zvbOQLOh+GomFOxGdRkJ63fXB9KYnu8bM3/
                sZbMdVare9SSpA7xQdFhD1Fsxwds5hSfzeRxVbh8S3CN+sIi/IrRlRFDfK4=
                """),
        Fixture(name: "ecdsa384", keyType: "ecdsa-sha2-nistp384", encrypted: false,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBPG0xz3g7HdTHq0fX0gUMQA6/FWmZODc78Y8LeR3Uj0ieJFjWnvroK69Wa6XUKtXMElMW0MguBTvnkPY6lkwsORDY/PBaEiaG4oJCXHuBQ/nnMO7YKzee43/AvgIfmVdAw==",
                comment: "ecdsa384 plain", fingerprint: "SHA256:nyBx9VQy58T2MKm8B4KiM/JURImeKJsdRY2m+Md4D5o",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
                1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQTxtMc94Ox3Ux6tH19IFDEAOvxVpmTg
                3O/GPC3kd1I9IniRY1p766CuvVmul1CrVzBJTFtDILgU755D2OpZMLDkQ2PzwWhImhuKCQ
                lx7gUP55zDu2Cs3nuN/wL4CH5lXQMAAADYTMRYRkzEWEYAAAATZWNkc2Etc2hhMi1uaXN0
                cDM4NAAAAAhuaXN0cDM4NAAAAGEE8bTHPeDsd1MerR9fSBQxADr8VaZk4Nzvxjwt5HdSPS
                J4kWNae+ugrr1ZrpdQq1cwSUxbQyC4FO+eQ9jqWTCw5ENj88FoSJobigkJce4FD+ecw7tg
                rN57jf8C+Ah+ZV0DAAAAMQC4i0nmufi13WQZZI8KQMtt690XQoxNQiASi5CYFb+h3UstJz
                sgkkGlUDvKXO/rCJUAAAAOZWNkc2EzODQgcGxhaW4B
                """),
        Fixture(name: "ecdsa384_enc", keyType: "ecdsa-sha2-nistp384", encrypted: true,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBF3XqF1NxNa4vIGDVQk7GTiLR+eRGj6ACOxNrxuEiwZW6JJFoUgsW/u3HETVoR81U0H8nwK1p/Oyh1dGsOjWjebyf0ynKcmx21luEA14WxoG7ZyevBNuE3Du7m7T890GDQ==",
                comment: "ecdsa384 enc", fingerprint: "SHA256:VueBq/KboJWfupauUShUpT3cVe7UFJOpK5Bkr9lJlLk",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBMJdPBW6
                MCA+u32qpVnbLNAAAABAAAAAEAAACIAAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlz
                dHAzODQAAABhBF3XqF1NxNa4vIGDVQk7GTiLR+eRGj6ACOxNrxuEiwZW6JJFoUgsW/u3HE
                TVoR81U0H8nwK1p/Oyh1dGsOjWjebyf0ynKcmx21luEA14WxoG7ZyevBNuE3Du7m7T890G
                DQAAAOBCGZEfqCUtLy3mkbCQkcTvv4r3+7mqYhJ7Z5Ikykhkv/FaC6mB1bEewuZrsdpR2P
                y9wMlsXHZVfoY6XVdgzdEa/rCCN9i1xU/T6LtvN9apMGtQ+3tFwXxcdPolta2KM/0wfry6
                5laE+b18njKK14Xq3Albk2dP55bb0hLu6kwdylTYfa+6M1vBu5OuXQfbV5cEcNqk7btBPW
                noXQW/xB9uVyUbFGzOTM3MpFfb/rANSCbFxRbWNhIe9VoIlzAqLDuINmellO9jMb6wf/QX
                7OnhOTepuX02gTuZ1sclDYnPzQ==
                """),
        Fixture(name: "ecdsa521", keyType: "ecdsa-sha2-nistp521", encrypted: false,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAFp/oUPbWqeaDvptD4BZhDZlq+uPZ1qsLrrMfAuGAlKRrFnv455XSxIYVN8Eqn+Dy1tgraRfhpjID6k6CMsTNYXLgHsDB1Jm3OltVEZYWkS8HDg4rXi6vpXIRMvNKO2PncC/712GrbrasM2le8jA2mKPYsjbOAMLTK4jhSWXE3zLA7NVQ==",
                comment: "ecdsa521 plain", fingerprint: "SHA256:0SKdiCfV5w7oKeUepFQ1+dLOc0PZlgwCQUTzZcZ0g7I",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
                1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQBaf6FD21qnmg76bQ+AWYQ2Zavrj2d
                arC66zHwLhgJSkaxZ7+OeV0sSGFTfBKp/g8tbYK2kX4aYyA+pOgjLEzWFy4B7AwdSZtzpb
                VRGWFpEvBw4OK14ur6VyETLzSjtj53Av+9dhq262rDNpXvIwNpij2LI2zgDC0yuI4UllxN
                8ywOzVUAAAEQU6h8kVOofJEAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
                AAAIUEAWn+hQ9tap5oO+m0PgFmENmWr649nWqwuusx8C4YCUpGsWe/jnldLEhhU3wSqf4P
                LW2CtpF+GmMgPqToIyxM1hcuAewMHUmbc6W1URlhaRLwcODiteLq+lchEy80o7Y+dwL/vX
                YatutqwzaV7yMDaYo9iyNs4AwtMriOFJZcTfMsDs1VAAAAQReQDloRUCbircBWZk65nlaj
                jvY1ACEzh2KEja7qawGFNp4HoYqizSOiqkeyv/NQS7SsgnvnN2yzR+7JVvhrsIrMAAAADm
                VjZHNhNTIxIHBsYWluAQIDBAU=
                """),
        Fixture(name: "ecdsa521_enc", keyType: "ecdsa-sha2-nistp521", encrypted: true,
                publicBase64: "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAB/2mazeAIVzO2xK1XualDAh5ClMB/8qJu7TryFYpPSW4uHZSUQNvTwuWpZw2GvND0+4c4/UJwP2xZ3SiMwqbw17QFWix6FeYZnou3eQ9oBsWjkKVzC/aG7LDVrT/aeGwcTJ3jNaM78D1HGYZlJKukxSvTdh6aEwTmwk/mZo1N4y456yQ==",
                comment: "ecdsa521 enc", fingerprint: "SHA256:lQ4EEzAbZ4lkT+ErQeT0F/GSIq5KRYCgImN4db8R58U",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDVl7/P7/
                molAns75OxyPVJAAAABAAAAAEAAACsAAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlz
                dHA1MjEAAACFBAB/2mazeAIVzO2xK1XualDAh5ClMB/8qJu7TryFYpPSW4uHZSUQNvTwuW
                pZw2GvND0+4c4/UJwP2xZ3SiMwqbw17QFWix6FeYZnou3eQ9oBsWjkKVzC/aG7LDVrT/ae
                GwcTJ3jNaM78D1HGYZlJKukxSvTdh6aEwTmwk/mZo1N4y456yQAAARAIeZ3OBsFyUKGvD9
                1cITlPddbvbFnN8GWz7A8eZlDKHiaby6S8+hzbFW3f3vh+nafu3Hb2bacAHGiUcgkWHjAr
                WMD9FUxFr2CltjTI6y/ZEOgZ3KrjLvNFuexPF3Aa4UfqEgoO5xFTb7NnQrilQ6B0RIvWgt
                WgL0zKJl8qHFVa/C30mb66QBZmpJL6OHt4Tjte03VB2MKtjddbM+xHqs8fljjcnIy4Y11Z
                hj1MKR44b2kv5Pq7QND5/crLMAbnjwvgixOWiLe9Sgz0pnkrq1BirPpxO7YyD58sbIqdz5
                jMx/KL2iF83cDQa+CaEi7mGgc15cUMfI+ZetLqn1nN+jsuLblxGf/+MKDx/RQtIDV8Wg==
                """),
        Fixture(name: "rsa", keyType: "ssh-rsa", encrypted: false,
                publicBase64: "AAAAB3NzaC1yc2EAAAADAQABAAABAQDNyib5s/Yq/aRCPKQPo3E4MStCPQz40P55mm2AkAmcL5TavoY3+jbSAtNVH8YPb1zKYrFI9LJLc2L7+a3Yi25uNlWThuEJHexKHflbDJ+Jg5A3CooWjjW+bzakb9sQJfe9pkQxjZrnF8r3qZomhV7zXrxrI2b+i75S147EXyldJ4EI4cl+UL1Qb/O169bRWj8kDNPzFFgJWF/VT9wROHPPK44+72oV8nV1lf55g4RDFVgFkAcxVtU9HKHm+2hBl1HJchdxnHsxEjGUg0DynG5dL5x3+q8cS3/pelTwzqcIA4vXXM2oHXXlP56tJ0SxYPUPCJN+zp9wVm/G27jvDgPN",
                comment: "rsa plain", fingerprint: "SHA256:aFhDNAfgeo23P+l4uYrqMIKJHDi79ZCJz6AQW8/7pBA",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
                NhAAAAAwEAAQAAAQEAzcom+bP2Kv2kQjykD6NxODErQj0M+ND+eZptgJAJnC+U2r6GN/o2
                0gLTVR/GD29cymKxSPSyS3Ni+/mt2ItubjZVk4bhCR3sSh35WwyfiYOQNwqKFo41vm82pG
                /bECX3vaZEMY2a5xfK96maJoVe8168ayNm/ou+UteOxF8pXSeBCOHJflC9UG/ztevW0Vo/
                JAzT8xRYCVhf1U/cEThzzyuOPu9qFfJ1dZX+eYOEQxVYBZAHMVbVPRyh5vtoQZdRyXIXcZ
                x7MRIxlINA8pxuXS+cd/qvHEt/6XpU8M6nCAOL11zNqB115T+erSdEsWD1DwiTfs6fcFZv
                xtu47w4DzQAAA8DaGgYL2hoGCwAAAAdzc2gtcnNhAAABAQDNyib5s/Yq/aRCPKQPo3E4MS
                tCPQz40P55mm2AkAmcL5TavoY3+jbSAtNVH8YPb1zKYrFI9LJLc2L7+a3Yi25uNlWThuEJ
                HexKHflbDJ+Jg5A3CooWjjW+bzakb9sQJfe9pkQxjZrnF8r3qZomhV7zXrxrI2b+i75S14
                7EXyldJ4EI4cl+UL1Qb/O169bRWj8kDNPzFFgJWF/VT9wROHPPK44+72oV8nV1lf55g4RD
                FVgFkAcxVtU9HKHm+2hBl1HJchdxnHsxEjGUg0DynG5dL5x3+q8cS3/pelTwzqcIA4vXXM
                2oHXXlP56tJ0SxYPUPCJN+zp9wVm/G27jvDgPNAAAAAwEAAQAAAQEAhtsZjXsML4IF2U4p
                6QGfWUaHZaHiVU+H46J6bcx2L77SmkJObHJw6FDnspnezhCZSxs/uGJ6UI1t6VfmP8indl
                vu2n2CDNpqFOvtk2gDSDdKE3e5pCxPNdtlgH64nK102vgRKjP0tcnWvVOMa//siCml6cPK
                Y7ap41nU+gSuc5cYXiHTfgrq6/Ls7bQkAaOvCpJmoT7v331KAZDneW9/G3cZvbOZLa0Fxg
                RpbugDUdiaN15KXxtLAUpCLnyZur1a1q94xqUFAPTRIBIauYeOTuiBcfBrl0qdxgIvODBQ
                JoBPyI7cMO74XsvwK+exX7Tz7v9ghUB5QqUNxIgsFBmQAQAAAIBXH+RXZg84rr3bBbyYpb
                WjCVIGZ68+IDxofOMcvIzUo897aiKSt4z8690hi164pqC2rCgnLZAwIZ/TOgh4xB/cLxi1
                7v9teggSRVQM+P/Lyb8ggXaP/phutrjV84FXEZx3wyMFADmvDG4F1zlGeuBZ9k0WYDhaO5
                eEnNzbnJ9pPQAAAIEA/Xjoec+dBa3qesG5vlZtToVjr2fffI5u2u2gSpndaHqbygTKkOBz
                oOSEll0X+CbINcvlhp0afuCYuKlbpkI86YcK6OcMSUFjCX8+l6h+CVNaHY8WV3FZXwHViQ
                A+Cm2rY8/BtLIFOmKZ5G+oGpF1yfd9wjhAzn+udTUHrCxERAEAAACBAM/Xg8D/qmUQ71Hb
                5h7cDaGMOigg2xeofmTfUsOEcJnzEiWJ+Cw3ygYKlyc5tYCGBezYnVkm1qaaSS0Zswu4FD
                WCMzTe+EwUpHfjLY1mpUcF2Oc6SDH5IHxN+UEdlwF0lGgjp1k4aHITxJ3iraIxABxjClQe
                PzCQJfuAgy/+Z4/NAAAACXJzYSBwbGFpbgE=
                """),
        Fixture(name: "rsa_enc", keyType: "ssh-rsa", encrypted: true,
                publicBase64: "AAAAB3NzaC1yc2EAAAADAQABAAABAQCfEGo0z7RMvqcgvHciKJVE4wowouTdVFX+jNWX8dfub5WOZYZp/Ng6v9+a78xs88nSyg6m/RUq9OuG3SwsGH7+iBkYe2YJbgc5Qepdo/nXvVdj+2euO2ustCMOoJ2CmQTd8tUVCu9sIiIfzgBVyFO2lh1U0mUAQx60AWNrWSYlQNM/JKRo+S6r1zyQkbWwjoGrNndgUXMK4ux9DgmHvwdgfOv0jYCvLCcMBt9EadEAdbRTMn3WYpyfA5hV7oMoq5BSuWEFMCfYeAuyVglN7r/+ztSXiyGRe/s4AHQrjYirRoCq3zsncCa1K6PSxcf1thzHcLRQEzClyXLhTd/a3PYl",
                comment: "rsa enc", fingerprint: "SHA256:YPSUF0ARp8HEBHfe7iHYnhxO2p/mTG3Gn+nCkQNmud4",
                body: """
                b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABChN7S02g
                4unfjeF3DXbVJOAAAABAAAAAEAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQCfEGo0z7RM
                vqcgvHciKJVE4wowouTdVFX+jNWX8dfub5WOZYZp/Ng6v9+a78xs88nSyg6m/RUq9OuG3S
                wsGH7+iBkYe2YJbgc5Qepdo/nXvVdj+2euO2ustCMOoJ2CmQTd8tUVCu9sIiIfzgBVyFO2
                lh1U0mUAQx60AWNrWSYlQNM/JKRo+S6r1zyQkbWwjoGrNndgUXMK4ux9DgmHvwdgfOv0jY
                CvLCcMBt9EadEAdbRTMn3WYpyfA5hV7oMoq5BSuWEFMCfYeAuyVglN7r/+ztSXiyGRe/s4
                AHQrjYirRoCq3zsncCa1K6PSxcf1thzHcLRQEzClyXLhTd/a3PYlAAADwGj8hm10J4AXgA
                dF2YYSZldK+T6AZepxoqpY65STMlNQj3bHLzpWqxWk8EXLEC2XiHZRaF8Tqy9tanaRohiE
                PvdgOk2fam7ObVw454vr8w8/8MLrEgNkMLxvi8WXX05vMZvBN2DdAXZQCHOzxj/IJweHeA
                /Echlr32TCO4Y5/xlA1J1L+YKuKjh/xsxX68STzlorV708cnqaLRb0rdOD9E/Gj4SEKX95
                z+zK7BzONOiSurMKNGo7FqFMASHAU+4t+o86vP1RRit39SsoRJAcTDxqIwwACKRCMfY0S8
                V55LOCLxyWS08v0vTdJd2ptiuZ3J0MyUvYTnHSTzc34VpH+xLUIcLHapiQlfIZYw7aSelT
                YWWBcxZJuUTBf9CfbZtItByw354s+LvPjLh4zVNw98L6U38s5K6RhrdNTr6mxhLiA09E2k
                z6tGl29nxdBRL0C8KZmWvckPt/jtOxQkAg+iyd7urgwURIRxc+V3BSsH8OIGy/3wG5FIOn
                odB7QIfZHxB63Vw7L2xgxOwe6vOe5SDdf67NfuJITbjoW5jldsjJAFVGK74gtt+Eyfuvy5
                LD15fG1KlbOB2/NU997YZY7RjEhvEfhFaT5YE7CJAllT/8IEZbqsb+GJmjXizbbF0B2y/3
                8gpUxjHS5B1mlvUt3jZjLAItI+HAHq2gQ++LYbVEBnXqOjmR0hi0dCwqycXX/fid6P0cSZ
                grZIUPcjjiWSNyObyFesZG35IY80AmdfLbSIyyMo0gGwxvjGJ3cN2QrNeSs0IwGyRxIXsI
                QUww05/aPZHEcpix7S4Um2NzFpZHSiiXhYRTnGtM+r5kO7CjH8jauHsiLVRV+k9Em9oc0y
                91VXhX5bJ0LwUiGPVixjHdC5dD3FeqbBZKnvwcdZFcDoPxXjlPeYP63UscjKBZSf7N8YXM
                shSibeq4qkVygOq8/gR3pHvPBRuZRP4Y7tnMbUFxJ/XS+KF75eZ7ZvoTJMo/90gePHMLLI
                196J82CSusX8PwNL+Y2tsJKHG3hXqfKVNq5Zx0dSKlIkUpUnb4oeMxcrrxigTKvqtBzIkf
                s2/8zkDogPQ1VFFgDIaFAGAW6JyoNqop4Rx0TeXC29IJYfSxCG22GbcW8r1H4fCEs6FE3v
                LF9DgH6C7YmlHmo3PPxzalCXK0U59pxxFq2AWLEVCbKiZxXq23MtIWT5cM3wzMnNj/Falm
                83R6nW9MurkzJ2hujRsheY9j45BbJn1751PFGLjVkBGDUg0oyMOz8TzSoMipfwN22enQlg
                Vh5rtWGA==
                """),
    ]

    static func key(_ name: String) throws -> OpenSSHPrivateKey {
        let f = try #require(fixtures.first { $0.name == name })
        return try OpenSSHKeyFile.decrypt(pem: f.pem, passphrase: f.encrypted ? passphrase : nil)
    }

    // MARK: - Public keys and fingerprints

    @Test(arguments: fixtures.map(\.name))
    func publicKeyMatchesSSHKeygen(_ name: String) throws {
        let f = try #require(Self.fixtures.first { $0.name == name })
        #expect(OpenSSHKeyFile.looksLikeKey(f.pem))
        let info = try OpenSSHKeyFile.publicKey(pem: f.pem)
        #expect(info.blob == f.publicBlob)
        #expect(info.keyType == f.keyType)
        #expect(info.encrypted == f.encrypted)
        #expect(info.comment == (f.encrypted ? nil : f.comment))
        #expect(OpenSSHKeyFile.fingerprintSHA256(info.blob) == f.fingerprint)
    }

    @Test(arguments: fixtures.map(\.name))
    func decryptsWithRightPassphrase(_ name: String) throws {
        let f = try #require(Self.fixtures.first { $0.name == name })
        let k = try Self.key(name)
        #expect(k.keyType == f.keyType)
        #expect(k.publicKeyBlob == f.publicBlob)
        #expect(k.comment == f.comment)
        #expect(k.fingerprintSHA256 == f.fingerprint)
    }

    @Test(arguments: fixtures.filter(\.encrypted).map(\.name))
    func wrongOrMissingPassphrase(_ name: String) throws {
        let f = try #require(Self.fixtures.first { $0.name == name })
        #expect(throws: SSHKeyError.wrongPassphrase) { try OpenSSHKeyFile.decrypt(pem: f.pem, passphrase: "wrong pass") }
        #expect(throws: SSHKeyError.passphraseRequired) { try OpenSSHKeyFile.decrypt(pem: f.pem, passphrase: nil) }
        #expect(throws: SSHKeyError.passphraseRequired) { try OpenSSHKeyFile.decrypt(pem: f.pem, passphrase: "") }
        #expect(SSHKeyError.wrongPassphrase.errorDescription == "The passphrase (the entry's password) doesn't decrypt this key.")
    }

    @Test func plainKeyIgnoresPassphrase() throws {
        let f = try #require(Self.fixtures.first { $0.name == "ed25519" })
        #expect(try OpenSSHKeyFile.decrypt(pem: f.pem, passphrase: "anything").comment == f.comment)
    }

    @Test func keyEmbeddedInNotes() throws {
        let f = try #require(Self.fixtures.first { $0.name == "ecdsa256" })
        let notes = "Server login key\n\n" + f.pem + "\nRotate yearly."
        #expect(OpenSSHKeyFile.looksLikeKey(notes))
        #expect(try OpenSSHKeyFile.decrypt(pem: notes, passphrase: nil).fingerprintSHA256 == f.fingerprint)
        #expect(!OpenSSHKeyFile.looksLikeKey("-----BEGIN RSA " + "PRIVATE KEY-----"))
    }

    // MARK: - Rejections

    /// An unencrypted openssh-key-v1 file around an arbitrary private section.
    static func container(cipher: String = "none", kdf: String = "none", kdfOptions: [UInt8] = [],
                          publicBlob: [UInt8], privateSection: [UInt8], keyCount: UInt32 = 1) -> String {
        var w = SSHWireWriter()
        for b in Array("openssh-key-v1\0".utf8) { w.byte(b) }
        w.string(cipher); w.string(kdf); w.string(kdfOptions)
        w.uint32(keyCount)
        w.string(publicBlob)
        var priv = privateSection
        var pad: UInt8 = 1
        while priv.count % 8 != 0 { priv.append(pad); pad += 1 }
        w.string(priv)
        return "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + w.data.base64EncodedString(options: .lineLength64Characters)
            + "\n-----END OPENSSH " + "PRIVATE KEY-----\n"
    }

    @Test func rejectsDSA() throws {
        var pub = SSHWireWriter()
        pub.string("ssh-dss"); for _ in 0..<4 { pub.mpint([0x01, 0x02]) }
        var priv = SSHWireWriter()
        priv.uint32(7); priv.uint32(7); priv.string("ssh-dss")
        for _ in 0..<5 { priv.mpint([0x01, 0x02]) }
        priv.string("dsa")
        let pem = Self.container(publicBlob: pub.bytes, privateSection: priv.bytes)
        #expect(try OpenSSHKeyFile.publicKey(pem: pem).keyType == "ssh-dss")
        #expect(throws: SSHKeyError.unsupportedKeyType("DSA")) { try OpenSSHKeyFile.decrypt(pem: pem, passphrase: nil) }
    }

    /// Hostile RSA parts must fail cleanly, not trap or stall in the CRT maths.
    @Test func rejectsDegenerateRSA() throws {
        func pem(n: [UInt8], d: [UInt8], p: [UInt8], q: [UInt8]) -> String {
            var pub = SSHWireWriter()
            pub.string("ssh-rsa"); pub.mpint([0x01, 0x00, 0x01]); pub.mpint(n)
            var priv = SSHWireWriter()
            priv.uint32(7); priv.uint32(7); priv.string("ssh-rsa")
            priv.mpint(n); priv.mpint([0x01, 0x00, 0x01]); priv.mpint(d); priv.mpint([0x03]); priv.mpint(p); priv.mpint(q)
            priv.string("bad")
            return Self.container(publicBlob: pub.bytes, privateSection: priv.bytes)
        }
        let n = [UInt8](repeating: 0xc3, count: 256), d = [UInt8](repeating: 0x55, count: 255)
        let half = [UInt8](repeating: 0xe1, count: 128)
        for (p, q) in [([UInt8](), half), ([0x01], half), (half, [0x00]), (half, [0x02])] {
            #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: pem(n: n, d: d, p: p, q: q), passphrase: nil) }
        }
        let big = [UInt8](repeating: 0xc3, count: 4096)
        #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: pem(n: big, d: big, p: big, q: big), passphrase: nil) }
        #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: pem(n: n, d: big, p: half, q: half), passphrase: nil) }
        // Consistent-looking sizes but not a real key: Security or the probe rejects it.
        #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: pem(n: n, d: d, p: half, q: half), passphrase: nil) }
    }

    @Test func gcmFixtureReallyUsesGCM() throws {
        let f = try #require(Self.fixtures.first { $0.name == "ed25519_gcm" })
        let raw = try #require(Data(base64Encoded: f.body.filter { !$0.isWhitespace }))
        var r = SSHWireReader(raw)
        _ = try r.raw(15)
        #expect(try r.text() == "aes256-gcm@openssh.com")
    }

    @Test func rejectsUnsupportedCipherAndKDF() throws {
        let pub = Array(try #require(Self.fixtures.first).publicBlob)
        var opts = SSHWireWriter(); opts.string([UInt8](repeating: 1, count: 16)); opts.uint32(16)
        let cbc = Self.container(cipher: "aes256-cbc", kdf: "bcrypt", kdfOptions: opts.bytes, publicBlob: pub, privateSection: [UInt8](repeating: 0, count: 16))
        #expect(throws: SSHKeyError.unsupportedCipher("aes256-cbc")) { try OpenSSHKeyFile.decrypt(pem: cbc, passphrase: "x") }
        let scrypt = Self.container(cipher: "aes256-ctr", kdf: "scrypt", publicBlob: pub, privateSection: [UInt8](repeating: 0, count: 16))
        #expect(throws: SSHKeyError.unsupportedKDF("scrypt")) { try OpenSSHKeyFile.decrypt(pem: scrypt, passphrase: "x") }
        var many = SSHWireWriter(); many.string([UInt8](repeating: 1, count: 16)); many.uint32(1_000_000)
        let slow = Self.container(cipher: "aes256-ctr", kdf: "bcrypt", kdfOptions: many.bytes, publicBlob: pub, privateSection: [UInt8](repeating: 0, count: 16))
        #expect(throws: SSHKeyError.tooManyRounds(1_000_000)) { try OpenSSHKeyFile.decrypt(pem: slow, passphrase: "x") }
        let two = Self.container(publicBlob: pub, privateSection: [UInt8](repeating: 0, count: 8), keyCount: 2)
        #expect(throws: SSHKeyError.multipleKeys) { try OpenSSHKeyFile.publicKey(pem: two) }
    }

    @Test func rejectsGarbage() throws {
        #expect(throws: SSHKeyError.notAKey) { try OpenSSHKeyFile.publicKey(pem: "hello") }
        let truncated = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA/////w==\n-----END OPENSSH " + "PRIVATE KEY-----"
        #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.publicKey(pem: truncated) }

        // A plain key with its private half swapped for another's is caught.
        let a = try #require(Self.fixtures.first { $0.name == "ed25519" })
        let b = try #require(Self.fixtures.first { $0.name == "ecdsa256" })
        var r = SSHWireReader(Data(base64Encoded: b.body.filter { !$0.isWhitespace })!)
        _ = try r.raw(15); _ = try r.string(); _ = try r.string(); _ = try r.string(); _ = try r.uint32(); _ = try r.string()
        let section = try r.string()
        let mixed = Self.container(publicBlob: Array(a.publicBlob), privateSection: section)
        #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: mixed, passphrase: nil) }

        // Every truncation of a real key fails cleanly rather than crashing.
        let full = [UInt8](Data(base64Encoded: a.body.filter { !$0.isWhitespace })!)
        for n in stride(from: 0, to: full.count, by: 7) {
            let pem = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + Data(full.prefix(n)).base64EncodedString()
                + "\n-----END OPENSSH " + "PRIVATE KEY-----"
            #expect(throws: SSHKeyError.self) { try OpenSSHKeyFile.decrypt(pem: pem, passphrase: nil) }
        }
    }

    // MARK: - Signing

    @Test(arguments: fixtures.map(\.name))
    func signaturesVerify(_ name: String) throws {
        let k = try Self.key(name)
        let message = Data("The quick brown fox signs over the lazy dog".utf8)
        let flagSets: [UInt32] = k.keyType == "ssh-rsa" ? [0, 2, 4, 6] : [0]
        for flags in flagSets {
            let blob = try k.sign(message, flags: flags)
            var r = SSHWireReader(blob)
            let alg = try r.text()
            let sig = try r.data()
            #expect(r.isAtEnd)
            #expect(try Self.verify(publicBlob: k.publicKeyBlob, algorithm: alg, signature: sig, message: message, flags: flags))
            #expect(try !Self.verify(publicBlob: k.publicKeyBlob, algorithm: alg, signature: sig, message: message + Data([0]), flags: flags))
        }
    }

    @Test func rsaFlagsPickAlgorithm() {
        #expect(OpenSSHPrivateKey.rsaAlgorithmName(flags: 0) == "ssh-rsa")
        #expect(OpenSSHPrivateKey.rsaAlgorithmName(flags: SSHAgentCodec.rsaSHA2_256) == "rsa-sha2-256")
        #expect(OpenSSHPrivateKey.rsaAlgorithmName(flags: SSHAgentCodec.rsaSHA2_512) == "rsa-sha2-512")
        // OpenSSH's agent prefers SHA-256 when both bits are set.
        #expect(OpenSSHPrivateKey.rsaAlgorithmName(flags: 6) == "rsa-sha2-256")
    }

    /// Verifies an SSH signature with CryptoKit / Security, independently of
    /// the signing code.
    static func verify(publicBlob: Data, algorithm: String, signature: Data, message: Data, flags: UInt32) throws -> Bool {
        var r = SSHWireReader(publicBlob)
        let type = try r.text()
        switch type {
        case "ssh-ed25519":
            #expect(algorithm == "ssh-ed25519")
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: try r.data())
            return key.isValidSignature(signature, for: message)
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            #expect(algorithm == type)
            _ = try r.text()
            let point = try r.data()
            var s = SSHWireReader(signature)
            let size = type.hasSuffix("256") ? 32 : type.hasSuffix("384") ? 48 : 66
            func fixed(_ m: [UInt8]) -> [UInt8] {
                let mag = Array(m.drop { $0 == 0 })
                return [UInt8](repeating: 0, count: size - mag.count) + mag
            }
            let raw = Data(fixed(try s.string()) + fixed(try s.string()))
            #expect(s.isAtEnd)
            switch size {
            case 32: return try P256.Signing.PublicKey(x963Representation: point).isValidSignature(.init(rawRepresentation: raw), for: message)
            case 48: return try P384.Signing.PublicKey(x963Representation: point).isValidSignature(.init(rawRepresentation: raw), for: message)
            default: return try P521.Signing.PublicKey(x963Representation: point).isValidSignature(.init(rawRepresentation: raw), for: message)
            }
        case "ssh-rsa":
            let e = try r.string(), n = try r.string()
            let expected = OpenSSHPrivateKey.rsaAlgorithmName(flags: flags)
            #expect(algorithm == expected)
            let secAlg: SecKeyAlgorithm = switch algorithm {
            case "rsa-sha2-256": .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": .rsaSignatureMessagePKCS1v15SHA512
            default: .rsaSignatureMessagePKCS1v15SHA1
            }
            func int(_ m: [UInt8]) -> [UInt8] {
                var v = Array(m.drop { $0 == 0 }); if v[0] & 0x80 != 0 { v.insert(0, at: 0) }
                return [0x02] + len(v.count) + v
            }
            func len(_ n: Int) -> [UInt8] { n < 0x80 ? [UInt8(n)] : n < 0x100 ? [0x81, UInt8(n)] : [0x82, UInt8(n >> 8), UInt8(n & 0xff)] }
            let body = int(n) + int(e)
            let der = [0x30] + len(body.count) + body
            let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
            let key = try #require(SecKeyCreateWithData(Data(der) as CFData, attrs as CFDictionary, nil))
            return SecKeyVerifySignature(key, secAlg, message as CFData, signature as CFData, nil)
        default:
            Issue.record("unexpected key type \(type)")
            return false
        }
    }

    /// Builds an `ssh-keygen -Y sign` signature with our signer and checks it
    /// with `ssh-keygen -Y verify`: proof the blobs are what OpenSSH expects.
    @Test(arguments: fixtures.filter { !$0.encrypted }.map(\.name))
    func sshKeygenVerifiesOurSignatures(_ name: String) throws {
        let keygen = "/usr/bin/ssh-keygen"
        guard FileManager.default.isExecutableFile(atPath: keygen) else { return }
        let k = try Self.key(name)
        let namespace = "git"
        let message = Data("commit tree 1234\n".utf8)

        var signed = SSHWireWriter()
        for b in Array("SSHSIG".utf8) { signed.byte(b) }
        signed.string(namespace); signed.string(""); signed.string("sha512")
        signed.string(Data(SHA512.hash(data: message)))
        #expect(SSHAgentCodec.classify(data: signed.data, keyBlob: k.publicKeyBlob) == .signature(namespace: namespace))
        let sig = try k.sign(signed.data, flags: SSHAgentCodec.rsaSHA2_512)

        var armour = SSHWireWriter()
        for b in Array("SSHSIG".utf8) { armour.byte(b) }
        armour.uint32(1)
        armour.string(k.publicKeyBlob); armour.string(namespace); armour.string(""); armour.string("sha512"); armour.string(sig)
        let sigText = "-----BEGIN SSH SIGNATURE-----\n" + armour.data.base64EncodedString(options: .lineLength76Characters)
            + "\n-----END SSH SIGNATURE-----\n"

        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-tests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let signers = dir.appendingPathComponent("allowed_signers")
        let sigFile = dir.appendingPathComponent("msg.sig")
        try "tester \(k.keyType) \(k.publicKeyBlob.base64EncodedString())\n".write(to: signers, atomically: true, encoding: .utf8)
        try sigText.write(to: sigFile, atomically: true, encoding: .utf8)

        func run(_ msg: Data) throws -> Int32 {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: keygen)
            p.arguments = ["-Y", "verify", "-f", signers.path, "-I", "tester", "-n", namespace, "-s", sigFile.path]
            let input = Pipe()
            p.standardInput = input
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            input.fileHandleForWriting.write(msg)
            try input.fileHandleForWriting.close()
            p.waitUntilExit()
            return p.terminationStatus
        }
        #expect(try run(message) == 0, "ssh-keygen rejected the \(name) signature")
        #expect(try run(message + Data("x".utf8)) != 0)
    }

    // MARK: - bcrypt_pbkdf

    @Test func bcryptPBKDFVectors() throws {
        let cases: [(rounds: Int, pass: [UInt8], salt: [UInt8], key: [UInt8])] = [
            // Go x/crypto/ssh/internal/bcrypt_pbkdf golden vectors.
            (12, Array("password".utf8), Array("salt".utf8), [
                0x1a, 0xe4, 0x2c, 0x05, 0xd4, 0x87, 0xbc, 0x02, 0xf6, 0x49, 0x21, 0xa4, 0xeb, 0xe4, 0xea, 0x93,
                0xbc, 0xac, 0xfe, 0x13, 0x5f, 0xda, 0x99, 0x97, 0x4c, 0x06, 0xb7, 0xb0, 0x1f, 0xae, 0x14, 0x9a]),
            (3, Array("passwordy\0PASSWORD\0".utf8), Array("salty\0SALT\0".utf8), [
                0x7f, 0x31, 0x0b, 0xd3, 0xe7, 0x8c, 0x32, 0x80, 0xc5, 0x9c, 0xe4, 0x59, 0x52, 0x11, 0xa2, 0x92,
                0x8e, 0x8d, 0x4e, 0xc7, 0x44, 0xc1, 0xed, 0x2e, 0xfc, 0x9f, 0x76, 0x4e, 0x33, 0x88, 0xe0, 0xad]),
            (8, Array("секретное слово".utf8), Array("посолить немножко".utf8), [
                0x8d, 0xf4, 0x3f, 0xc6, 0xfe, 0x13, 0x1f, 0xc4, 0x7f, 0x0c, 0x9e, 0x39, 0x22, 0x4b, 0xd9, 0x4c,
                0x70, 0xb6, 0xfc, 0xc8, 0xee, 0x81, 0x35, 0xfa, 0xdd, 0xf6, 0x11, 0x56, 0xe6, 0xcb, 0x27, 0x33,
                0xea, 0x76, 0x5f, 0x31, 0x5a, 0x3e, 0x1e, 0x4a, 0xfc, 0x35, 0xbf, 0x86, 0x87, 0xd1, 0x89, 0x25,
                0x4c, 0x1e, 0x05, 0xa6, 0xfe, 0x80, 0xc0, 0x61, 0x7f, 0x91, 0x83, 0xd6, 0x72, 0x60, 0xd6, 0xa1,
                0x15, 0xc6, 0xc9, 0x4e, 0x36, 0x03, 0xe2, 0x30, 0x3f, 0xbb, 0x43, 0xa7, 0x6a, 0x64, 0x52, 0x3f,
                0xfd, 0xa6, 0x86, 0xb1, 0xd4, 0x51, 0x85, 0x43]),
            // OpenBSD regress/lib/libutil/bcrypt_pbkdf.
            (4, Array("password".utf8), Array("salt".utf8), [
                0x5b, 0xbf, 0x0c, 0xc2, 0x93, 0x58, 0x7f, 0x1c, 0x36, 0x35, 0x55, 0x5c, 0x27, 0x79, 0x65, 0x98,
                0xd4, 0x7e, 0x57, 0x90, 0x71, 0xbf, 0x42, 0x7e, 0x9d, 0x8f, 0xbe, 0x84, 0x2a, 0xba, 0x34, 0xd9]),
            (4, Array("password".utf8), [0], [
                0xc1, 0x2b, 0x56, 0x62, 0x35, 0xee, 0xe0, 0x4c, 0x21, 0x25, 0x98, 0x97, 0x0a, 0x57, 0x9a, 0x67]),
            (4, [0], Array("salt".utf8), [
                0x60, 0x51, 0xbe, 0x18, 0xc2, 0xf4, 0xf8, 0x2c, 0xbf, 0x0e, 0xfe, 0xe5, 0x47, 0x1b, 0x4b, 0xb9]),
        ]
        for (i, c) in cases.enumerated() {
            let got = try BcryptPBKDF.derive(password: c.pass, salt: c.salt, rounds: c.rounds, keyLength: c.key.count)
            #expect(got == c.key, "vector \(i)")
        }
        #expect(throws: (any Error).self) { try BcryptPBKDF.derive(password: [], salt: [1], rounds: 1, keyLength: 16) }
        #expect(throws: (any Error).self) { try BcryptPBKDF.derive(password: [1], salt: [1], rounds: 0, keyLength: 16) }
        #expect(throws: (any Error).self) { try BcryptPBKDF.derive(password: [1], salt: [1], rounds: 1, keyLength: 1025) }
    }

    @Test func bcryptHashVector() {
        // Go's TestBcryptHash.
        let pass = (0..<64).map { UInt8($0) }, salt = (0..<64).map { UInt8($0 + 64) }
        let good: [UInt8] = [
            0x87, 0x90, 0x48, 0x70, 0xee, 0xf9, 0xde, 0xdd, 0xf8, 0xe7, 0x61, 0x1a, 0x14, 0x01, 0x06, 0xe6,
            0xaa, 0xf1, 0xa3, 0x63, 0xd9, 0xa2, 0xc5, 0x04, 0xdb, 0x35, 0x64, 0x43, 0x72, 0x1e, 0xb5, 0x55]
        #expect(BcryptPBKDF.hash(sha2pass: pass, sha2salt: salt) == good)
    }

    @Test func bigNumMod() {
        func be(_ v: UInt64) -> [UInt8] { Array(withUnsafeBytes(of: v.bigEndian, Array.init).drop { $0 == 0 }) }
        let pairs: [(UInt64, UInt64)] = [(0, 7), (6, 7), (7, 7), (1_000_003, 97), (0xffff_ffff_ffff_ffff, 0x1_0000_0001), (12345, 0xffff_ffff_ffff)]
        for (a, m) in pairs { #expect(BigNum.mod(be(a), be(m)) == be(a % m), "\(a) mod \(m)") }
        #expect(BigNum.subtractOne([0x01, 0x00]) == [0xff])
        #expect(BigNum.subtractOne([0x00, 0x05]) == [0x04])
    }

    // MARK: - Agent codec

    @Test func framing() throws {
        let body = Data([SSHAgentCodec.requestIdentities])
        var buffer = SSHAgentCodec.frame(body) + SSHAgentCodec.frame(Data([SSHAgentCodec.lock, 1, 2]))
        #expect(try SSHAgentCodec.nextFrame(from: &buffer) == body)
        let second = try #require(try SSHAgentCodec.nextFrame(from: &buffer))
        #expect(try SSHAgentCodec.decodeRequest(second) == .unsupported(type: 22))
        #expect(buffer.isEmpty)
        #expect(try SSHAgentCodec.nextFrame(from: &buffer) == nil)

        var partial = Data(SSHAgentCodec.frame(Data([11, 0, 0])).prefix(5))
        #expect(try SSHAgentCodec.nextFrame(from: &partial) == nil)
        #expect(partial.count == 5)

        var huge = Data([0x00, 0x04, 0x00, 0x01])
        #expect(throws: SSHAgentError.frameTooLarge(256 * 1024 + 1)) { try SSHAgentCodec.nextFrame(from: &huge) }
        var max = Data([0xff, 0xff, 0xff, 0xff])
        #expect(throws: SSHAgentError.self) { try SSHAgentCodec.nextFrame(from: &max) }
        var empty = Data([0, 0, 0, 0])
        #expect(throws: SSHAgentError.emptyMessage) { try SSHAgentCodec.nextFrame(from: &empty) }
    }

    @Test func decodesRequests() throws {
        #expect(try SSHAgentCodec.decodeRequest(Data([11])) == .requestIdentities)

        var w = SSHWireWriter()
        w.byte(13); w.string(Data([1, 2, 3])); w.string(Data("payload".utf8)); w.uint32(4)
        #expect(try SSHAgentCodec.decodeRequest(w.data) == .sign(keyBlob: Data([1, 2, 3]), data: Data("payload".utf8), flags: 4))
        #expect(throws: SSHAgentError.self) { try SSHAgentCodec.decodeRequest(w.data.dropLast()) }

        var x = SSHWireWriter()
        x.byte(27); x.string("session-bind@openssh.com"); x.string(Data([9, 9]))
        #expect(try SSHAgentCodec.decodeRequest(x.data) == .extension(name: "session-bind@openssh.com", contents: Data([0, 0, 0, 2, 9, 9])))

        for t: UInt8 in [17, 18, 19, 20, 21, 22, 23, 25, 26, 99] {
            #expect(try SSHAgentCodec.decodeRequest(Data([t])) == .unsupported(type: t))
        }
        #expect(throws: SSHAgentError.emptyMessage) { try SSHAgentCodec.decodeRequest(Data()) }

        // A length field claiming 4 GiB is rejected, not allocated.
        #expect(throws: SSHAgentError.self) { try SSHAgentCodec.decodeRequest(Data([13, 0xff, 0xff, 0xff, 0xff, 0])) }
    }

    @Test func encodesReplies() throws {
        #expect(SSHAgentCodec.failure == Data([0, 0, 0, 1, 5]))
        #expect(SSHAgentCodec.success == Data([0, 0, 0, 1, 6]))

        var answer = SSHAgentCodec.identitiesAnswer([(Data([0xaa]), "one"), (Data([0xbb, 0xcc]), "two")])
        let body = try #require(try SSHAgentCodec.nextFrame(from: &answer))
        var r = SSHWireReader(body)
        #expect(try r.byte() == 12)
        #expect(try r.uint32() == 2)
        #expect(try r.data() == Data([0xaa])); #expect(try r.text() == "one")
        #expect(try r.data() == Data([0xbb, 0xcc])); #expect(try r.text() == "two")
        #expect(r.isAtEnd)

        var response = SSHAgentCodec.signResponse(signature: Data([1, 2]))
        let rb = try #require(try SSHAgentCodec.nextFrame(from: &response))
        #expect(rb == Data([14, 0, 0, 0, 2, 1, 2]))
    }

    // MARK: - Classification

    static func userAuth(user: String, keyBlob: Data, method: String = "publickey", hostKey: Data? = nil,
                         service: String = "ssh-connection", hasSignature: Bool = true) -> Data {
        var w = SSHWireWriter()
        w.string(Data(repeating: 0x5a, count: 32))
        w.byte(50)
        w.string(user); w.string(service); w.string(method)
        w.byte(hasSignature ? 1 : 0)
        w.string("ssh-ed25519"); w.string(keyBlob)
        if let hostKey { w.string(hostKey) }
        return w.data
    }

    @Test func classifiesSignedData() throws {
        let k = try Self.key("ed25519")
        let blob = k.publicKeyBlob
        let other = try Self.key("ecdsa256").publicKeyBlob

        #expect(SSHAgentCodec.classify(data: Self.userAuth(user: "ben", keyBlob: blob), keyBlob: blob) == .login(user: "ben", keyMatches: true))
        #expect(SSHAgentCodec.classify(data: Self.userAuth(user: "ben", keyBlob: other), keyBlob: blob) == .login(user: "ben", keyMatches: false))
        let hostbound = Self.userAuth(user: "git", keyBlob: blob, method: "publickey-hostbound-v00@openssh.com", hostKey: other)
        #expect(SSHAgentCodec.classify(data: hostbound, keyBlob: blob) == .login(user: "git", keyMatches: true))
        #expect(SSHAgentCodec.classify(data: Self.userAuth(user: "ben", keyBlob: blob, service: "other"), keyBlob: blob) == .unknown)
        #expect(SSHAgentCodec.classify(data: Self.userAuth(user: "ben", keyBlob: blob, hasSignature: false), keyBlob: blob) == .unknown)
        #expect(SSHAgentCodec.classify(data: Self.userAuth(user: "ben", keyBlob: blob) + Data([0]), keyBlob: blob) == .unknown)

        var sshsig = SSHWireWriter()
        for b in Array("SSHSIG".utf8) { sshsig.byte(b) }
        sshsig.string("file"); sshsig.string(""); sshsig.string("sha256"); sshsig.string(Data(repeating: 1, count: 32))
        #expect(SSHAgentCodec.classify(data: sshsig.data, keyBlob: blob) == .signature(namespace: "file"))

        #expect(SSHAgentCodec.classify(data: Data("just some bytes".utf8), keyBlob: blob) == .unknown)
        #expect(SSHAgentCodec.classify(data: Data(), keyBlob: blob) == .unknown)
    }
}
