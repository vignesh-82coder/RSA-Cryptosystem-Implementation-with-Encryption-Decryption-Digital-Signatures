import random    #importing the library for number generation
from sympy import isprime #importing the library for primality testing

def GCD_of_2num(a, b):                                         #FUNCTION FOR CALCULATING GCD OF TWO NUMBERS
    while b:
        a, b = b, a % b
    return a

def random_16bit_prime():                     #FUNCTION FOR GENERATING 16 BIT PRIME NUMBER
    while True:
        random_16bit_no = random.randint(2**15, 2**16 - 1)
        if isprime(random_16bit_no):  #primality checking
            return random_16bit_no

def random_e_generation(PHI_N):                          #FUNCTION FOR GENERATING RANDOM 'e'
    while True:
        e = random.randint(2, PHI_N - 1)
        if GCD_of_2num(e, PHI_N) == 1:      #checking the condition whether the gcd(e, Phi(N)) =1)
            return e

def modular_inverse(A1, M1):                                 #FUNCTION FOR FINDING MONULAR INVERSE to find d, where d=e^-1 mod phi(n)
    m0, x0, x1 = M1, 0, 1
    while A1 > 1:
        q = A1 // M1
        M1, A1 = A1 % M1, M1
        x0, x1 = x1 - q * x0, x0
    return x1 % m0

def sqr_and_mul(base, power, mod):      #FUNCTION FOR SQUARE AND MULTIPLICATION
    result = 1
    base = base % mod

    while power > 0:
        if power % 2 == 1:
            result = (result * base) % mod
        base = (base * base) % mod
        power //= 2

    return result

def convertion_from_string_to_Hex(Three_byte_chunk):                              #FUNCTION FOR CONVERTING STRING TO HEX
    hex_string = ''.join([f'{ord(char):02x}' for char in Three_byte_chunk])
    return '0x' + hex_string

def convertion_from_Hex_to_String(hexa_val):                          #FUNCTION FOR CONVERTING HEX TO STRING 
    hex_string = hexa_val[2:]
    string_value = ""
    for i in range(0, len(hex_string), 2):
        hex_byte = hex_string[i:i+2]
        decimal_value = int(hex_byte, 16)
        character = chr(decimal_value)
        string_value += character
    return string_value

def generation_of_all_parameters():                             #FUNCTION FOR PARAMETERS GENERATION
    p = random_16bit_prime()
    q = random_16bit_prime()
    while p == q:
        q = random_16bit_prime()

    N = p * q
    PHI_N = (p - 1) * (q - 1)
    e = random_e_generation(PHI_N)
    d = modular_inverse(e, PHI_N)

    return {
        'Value of P': p,
        'Value of Q': q,
        'Value of N': N,
        'Value of Phi(N)': PHI_N,
        'Public Key (e)': e,
        'Private Key (d)': d 
        
    }

def message_encryption(N, e, message):                    #FUNCTION FOR ENCRYPTING MESSAGE
    ciphertext = []
    Three_byte_chunks = [message[i:i + 3] for i in range(0, len(message), 3)]
    print("Message Chunks", Three_byte_chunks)

    for Three_byte_chunk in Three_byte_chunks:
        hex_string = convertion_from_string_to_Hex(Three_byte_chunk)
        integer_value = int(hex_string, 16)
        encrypted_value = sqr_and_mul(integer_value, e, N)
        ciphertext.append(encrypted_value)
        #print(f"(Hexadecimal): {hex_string}")
    
    return ciphertext

def message_decryption(N, d, encrypted_message):  # FUNCTION FOR DECRYPTING MESSAGE
    decrypted_chunks = []

    for Three_byte_chunk in encrypted_message:
        decrypted_value = sqr_and_mul(Three_byte_chunk, d, N)
        hexa_val = hex(decrypted_value)
        decrypted_Three_byte_chunk = convertion_from_Hex_to_String(hexa_val)
        decrypted_chunks.append(decrypted_Three_byte_chunk)

    decrypted_message = ''.join(decrypted_chunks)
    return decrypted_chunks, decrypted_message


def signature(N, e, message):                          #FUNCTION FOR SIGNING A MESSAGE
    sign = []
    Three_byte_chunks = [message[i:i + 3] for i in range(0, len(message), 3)]
    print("My Signature Chunks", Three_byte_chunks)

    for Three_byte_chunk in Three_byte_chunks:
        hex_string = convertion_from_string_to_Hex(Three_byte_chunk)
        integer_value = int(hex_string, 16)
        encrypted_value = sqr_and_mul(integer_value, e, N)
        sign.append(encrypted_value)
        #print(f"(My Signature Three_byte_chunks): {hex_string}")
    
    return sign

def Verify_sign(N, e, Signature, message):             #FUNCTION FOR VERIFYING A SIGNATURE
    verified_sign = ""

    for Three_byte_chunk in Signature:
        sign_check = sqr_and_mul(Three_byte_chunk, e, N)
        hexa_val = hex(sign_check)
        sign_Three_byte_chunk = convertion_from_Hex_to_String(hexa_val)
        verified_sign += sign_Three_byte_chunk
    return verified_sign == message

def main():                                            #DRIVER FUNCTION
    while True:
        print("Choose an operation to perform on RSA:")
        print("1: Generate all Parameters (P, Q, N, Phi(N), e and d)")
        print("2. Encrypt a Message")
        print("3. Decrypt a Message")
        print("4. Create a Signature")
        print("5. Verify a signature")
        print("6. Quit")

        choice = input("Enter your choice: ")

        if choice == '1':                                                       #PARAMETERS GENERATION PART
            params = generation_of_all_parameters()
            print("Generated Parameters:")
            for key, value in params.items():
                print(f"{key}: {value}")
            print(" ")    #for line spacing
        elif choice == '2':                                                      #ENCRYPTION PART
            N = int(input("Enter the value of N: "))
            e = int(input("Enter the value of e: "))
            message = input("Enter a small message: ")
            encrypted_message = message_encryption(N, e, message)
            print("Encrypted Message:", encrypted_message)
            print(" ")
        elif choice == '3':                                                      #DECRYPTION PART
            N = int(input("Enter the value of N: "))
            d = int(input("Enter the value of d: "))
            encrypted_message = [int(x) for x in input("Enter the encrypted message (space-separated integers): ").split()]
            decrypted_chunks, decrypted_message = message_decryption(N, d, encrypted_message)
            print("Decrypted message chunks:", decrypted_chunks)
            print("Decrypted Message:", decrypted_message)
            print(" ")
        elif choice == '4':                                                      #SIGNATURE PART
            N = int(input("Enter the value of N: "))
            d = int(input("Enter the value of d: "))
            message = input("Enter the original text (Your Name) to be signed: ")
            Signature = signature(N, d, message)
            print("Signed Text (Integers):", Signature)
            print(" ")
        elif choice == '5':                                                    #SIGNATURE VERIFICATION PART
            N = int(input("Enter the value of N: "))
            e = int(input("Enter the value of e: "))
            message_to_verify = (input("Enter the original message: "))
            Signature = [int(x) for x in input("Enter the signture Three_byte_chunks - Signed Text: (space-separated integers): ").split()]
            verified_sign = Verify_sign(N, e, Signature, message_to_verify)
            print(" ")
            if verified_sign:
                print("SIGNATURE VERIFIED SUCCESFULLY")
                print(" ")
            else:
             print("SIGNATURE VERFICATION FAILED")
             print(" ")
        elif choice == '6':
            break
        else:
            print("Invalid operation, select a valid operation")

if __name__ == '__main__':
    main()
