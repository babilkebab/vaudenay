mod tests{

    use rand::Rng;

    use crate::utils::{oracle, encrypt, decrypt};
    use crate::components::pkcs7::{unpad, ver_pkcs7};




    #[test]
    fn test_cbc() -> (){
        let text = "Bella a tutti ragazzi sono FaviJ diocan";
        let bytes = text.as_bytes();
        let ciphertext = encrypt(bytes);
        println!("{}, {}", bytes.len(), ciphertext.iter().count());
        let padded_plaintext = decrypt(&ciphertext);

        let plaintext = match ver_pkcs7(&padded_plaintext){
            true => unpad(&padded_plaintext),
            false => padded_plaintext
        };

        assert_eq!(plaintext, bytes);
        assert_eq!(String::from_utf8(plaintext).unwrap(), text);
    }

    #[test]
    fn test_ver_pkcs7() -> (){
        let mut rng = rand::rng();
        let mut text: Vec<u8> = (0..16).map(|_| rng.random_range(0..=255) ).collect();
        text[14] = 2;
        text[15] = 2;
        assert_eq!(ver_pkcs7(&text), true);

    }

    #[test]
    fn test_ver_pkcs7_false() -> (){
        let mut rng = rand::rng();
        let mut text: Vec<u8> = (0..16).map(|_| rng.random_range(0..=255) ).collect();
        text[14] = 3;
        text[15] = 2;
        assert_eq!(ver_pkcs7(&text), false);

    }




    #[test]
    fn test_oracle() -> (){
        let text = "Bella a tutti ragazzi sono FaviJ diocan";
        let bytes = text.as_bytes();
        let ciphertext = encrypt(bytes);

        assert_eq!(oracle(&ciphertext), true);
    }


    #[test]
    fn test_oracle_padding_error() -> (){
        let text = "Bella a tutti ragazzi sono FaviJ diocan";
        let bytes = text.as_bytes();
        let mut ciphertext = encrypt(bytes);
        let last_byte = ciphertext.iter().count() - 17; // last byte of second last block
        ciphertext[last_byte] += 1;

        assert_eq!(oracle(&ciphertext), false);
    }


    #[test]
    fn test_oracle_padding_error_2() -> (){
        let ciphertext = vec![
            72, 97, 107, 117, 110, 97, 32, 109, 97, 116, 97, 116, 97, 32, 114, 97, 94, 145, 82, 32, 144, 213, 70, 195, 61, 165, 121, 23, 
            189, 46, 12, 183, 32, 67, 105, 99, 99, 105, 111, 103, 97, 109, 101, 114, 56, 144, 26, 2];
        assert_eq!(oracle(&ciphertext), false);
    }






}
