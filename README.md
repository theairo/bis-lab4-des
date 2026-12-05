# Лабораторна робота 4. DES, CBC і CBC-MAC
sh run.sh enc KEYHEX вхідний_файл вихідний_файл шифрування (CBC, випадковий IV)
sh run.sh dec KEYHEX вхідний_файл вихідний_файл  розшифрування
sh run.sh mac KEYHEX вхідний_файл CBC-MAC, 16 hex-символів
sh run.sh verify KEYHEX вхідний_файл TAGHEX  OK (код 0) або FAIL (код 1)
sh run.sh block KEYHEX BLOCKHEX один блок DES
sh run.sh trace KEYHEX BLOCKHE один блок DES з раундовими ключами, L і R
sh run.sh interactive  ключ вводиться без показу на екрані

Приклад:


sh run.sh block 133457799BBCDFF1 0123456789ABCDEF
85E813540F0AB405

